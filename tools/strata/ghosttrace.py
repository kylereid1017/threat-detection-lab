"""Module 3 (GhostTrace): Stages 4-5 post-auth token lifecycle and AI-BEC cadence detector."""

from __future__ import annotations

import re
from collections import defaultdict
from datetime import datetime, timezone
from typing import Any

from tools.strata.models import ArtifactRecord, EvidenceRecord, hash_secret

FINANCIAL_KEYWORDS_RE = re.compile(
    r"\b(?:wire|invoice|ach|payment|remittance|bank|settlement|treasury|routing)\b",
    re.IGNORECASE,
)


def _parse_utc(ts: str) -> datetime | None:
    if not ts:
        return None
    try:
        cleaned = ts.strip()
        if cleaned.endswith("Z"):
            cleaned = cleaned[:-1] + "+00:00"
        dt = datetime.fromisoformat(cleaned)
        if dt.tzinfo is None:
            return dt.replace(tzinfo=timezone.utc)
        return dt.astimezone(timezone.utc)
    except ValueError:
        return None


def _classify_ua(ua: str) -> str:
    lower = (ua or "").lower()
    if not lower:
        return ""
    if "bav2ropc" in lower:
        return "bav2ropc"
    if "python-requests" in lower or "python-urllib" in lower or "aiohttp" in lower:
        return "python_http"
    if "go-http-client" in lower:
        return "go_http"
    if "axios" in lower or "node-fetch" in lower or "undici" in lower:
        return "node_http"
    if "curl" in lower:
        return "curl"
    if any(tok in lower for tok in ("mozilla/", "chrome/", "safari/", "edg/")):
        return "browser"
    return "programmatic_custom"


def _normalize_provider(asn_org: str) -> str:
    lower = (asn_org or "").lower()
    if "railway" in lower:
        return "railway"
    if "digitalocean" in lower:
        return "digitalocean"
    if "render" in lower:
        return "render"
    if "fly" in lower:
        return "flyio"
    if "amazon" in lower or "aws" in lower:
        return "aws"
    slug = re.sub(r"[^a-z0-9]+", "_", lower).strip("_")
    return slug or "paas"


class GhostTraceExtractor:
    """Deterministic Stages 4-5 extractor over Entra / M365 post-auth audit streams."""

    module_name = "ghosttrace"

    def extract(self, artifact: ArtifactRecord) -> list[EvidenceRecord]:
        """Extract post-compromise token-persistence and automation invariants."""
        events = artifact.identity_events
        if not events:
            return []

        records: list[EvidenceRecord] = []
        records.extend(self._detect_identity_collapse(artifact, events))
        records.extend(self._detect_paas_refresh_cadence(artifact, events))
        records.extend(self._detect_silent_no_device_mfa(artifact, events))
        records.extend(self._detect_llm_inbox_sweep(artifact, events))
        return records

    def _detect_identity_collapse(
        self,
        artifact: ArtifactRecord,
        events: list[dict[str, Any]],
    ) -> list[EvidenceRecord]:
        out: list[EvidenceRecord] = []
        by_principal: dict[tuple[str, str], list[dict[str, Any]]] = defaultdict(list)
        for ev in events:
            upn = str(ev.get("user_principal") or "")
            uid = str(ev.get("user_id") or "")
            if upn or uid:
                by_principal[(upn, uid)].append(ev)

        seen_vals: set[str] = set()
        for (upn, uid), group in sorted(by_principal.items()):
            human_evts = [
                e
                for e in group
                if str(e.get("client_arm", "")).lower() == "human"
                or (
                    str(e.get("asn_type", "")).lower() in ("residential", "corporate")
                    and _classify_ua(str(e.get("client_user_agent", ""))) == "browser"
                )
            ]
            replay_evts = [
                e
                for e in group
                if (
                    str(e.get("client_arm", "")).lower() == "agent"
                    or str(e.get("asn_type", "")).lower() in ("paas", "datacenter", "hosting")
                )
                and _classify_ua(str(e.get("client_user_agent", ""))) not in ("", "browser")
            ]
            if human_evts and replay_evts:
                h_ev = human_evts[0]
                r_ev = replay_evts[0]
                if h_ev is r_ev:
                    continue
                asn_type = str(r_ev.get("asn_type", "paas")).lower()
                ua_fam = _classify_ua(str(r_ev.get("client_user_agent", "")))
                val = f"identity_collapse:{asn_type}:{ua_fam}"
                if val in seen_vals:
                    continue
                seen_vals.add(val)
                principal_hash = hash_secret(f"{upn}|{uid}")
                r_id = str(r_ev.get("event_id") or "replay")
                out.append(
                    EvidenceRecord.build(
                        artifact_id=artifact.artifact_id,
                        module=self.module_name,
                        stage="stage_4_token_lifecycle",
                        invariant_id="INV_POSTAUTH_BORROWED_TOKEN_IDENTITY_COLLAPSE",
                        invariant_family="token_persistence",
                        value_norm=val,
                        raw_locator=f"telemetry:event_{r_id}",
                        verbatim_excerpt=(
                            f"principal={principal_hash} identical across human({h_ev.get('asn_type')}) "
                            f"and replay(asn_type={asn_type}, ua={r_ev.get('client_user_agent')})"
                        ),
                    )
                )
        return out

    def _detect_paas_refresh_cadence(
        self,
        artifact: ArtifactRecord,
        events: list[dict[str, Any]],
    ) -> list[EvidenceRecord]:
        out: list[EvidenceRecord] = []
        grouped: dict[tuple[str, str], list[tuple[datetime, dict[str, Any]]]] = defaultdict(list)

        for ev in events:
            grant = str(ev.get("grant_type") or "").lower()
            app = str(ev.get("client_app") or "")
            asn_type = str(ev.get("asn_type") or "").lower()
            if (grant == "refresh_token" or app.upper() == "BAV2ROPC") and asn_type in (
                "paas",
                "datacenter",
                "hosting",
            ):
                dt = _parse_utc(str(ev.get("timestamp_utc") or ""))
                if dt is not None:
                    provider = _normalize_provider(str(ev.get("source_asn_org") or ev.get("source_asn") or ""))
                    app_norm = app or "refresh_client"
                    grouped[(app_norm, provider)].append((dt, ev))

        for (app_norm, provider), items in sorted(grouped.items()):
            if len(items) < 2:
                continue
            items.sort(key=lambda pair: pair[0])
            deltas_h = [
                (items[i + 1][0] - items[i][0]).total_seconds() / 3600.0
                for i in range(len(items) - 1)
            ]
            mean_h = sum(deltas_h) / len(deltas_h)
            if 10.0 <= mean_h <= 14.0:
                cadence = "twice_daily_12h"
            elif 20.0 <= mean_h <= 28.0:
                cadence = "daily_24h"
            else:
                cadence = "periodic_machine_replay"

            first_id = str(items[0][1].get("event_id") or "ev0")
            last_id = str(items[-1][1].get("event_id") or "evN")
            out.append(
                EvidenceRecord.build(
                    artifact_id=artifact.artifact_id,
                    module=self.module_name,
                    stage="stage_4_token_lifecycle",
                    invariant_id="INV_POSTAUTH_PAAS_BAV2ROPC_CADENCE",
                    invariant_family="token_persistence",
                    value_norm=f"paas_refresh_cadence:{app_norm}:{provider}:{cadence}",
                    raw_locator=f"telemetry:event_{first_id}..event_{last_id}",
                    verbatim_excerpt=(
                        f"{len(items)} refresh replays via {app_norm} on {provider} "
                        f"(mean_interval={mean_h:.1f}h)"
                    ),
                )
            )
        return out

    def _detect_silent_no_device_mfa(
        self,
        artifact: ArtifactRecord,
        events: list[dict[str, Any]],
    ) -> list[EvidenceRecord]:
        mfa_ops = {"softwaretokenactivated", "register security info", "strongauthenticationmethodupdated"}
        access_ops = {"mailitemsaccessed", "searchqueryinitiated", "userloggedin"}

        parsed: list[tuple[datetime, dict[str, Any]]] = []
        for ev in events:
            dt = _parse_utc(str(ev.get("timestamp_utc") or ""))
            if dt is not None:
                parsed.append((dt, ev))
        parsed.sort(key=lambda pair: pair[0])

        out: list[EvidenceRecord] = []
        seen: set[str] = set()
        for idx, (mfa_dt, mfa_ev) in enumerate(parsed):
            op = str(mfa_ev.get("operation") or "").lower()
            if op not in mfa_ops:
                continue
            dev = str(mfa_ev.get("device_name") if mfa_ev.get("device_name") is not None else "").strip()
            if dev not in ("", "NO_DEVICE"):
                continue

            dormancy_min = 0.0
            for later_dt, later_ev in parsed[idx + 1 :]:
                if str(later_ev.get("operation") or "").lower() in access_ops:
                    dormancy_min = (later_dt - mfa_dt).total_seconds() / 60.0
                    break

            val = "silent_no_device_mfa_with_dormancy" if dormancy_min >= 120.0 else "silent_no_device_mfa"
            if val in seen:
                continue
            seen.add(val)
            mfa_id = str(mfa_ev.get("event_id") or "mfa")
            out.append(
                EvidenceRecord.build(
                    artifact_id=artifact.artifact_id,
                    module=self.module_name,
                    stage="stage_4_token_lifecycle",
                    invariant_id="INV_POSTAUTH_SILENT_NO_DEVICE_MFA",
                    invariant_family="token_persistence",
                    value_norm=val,
                    raw_locator=f"telemetry:event_{mfa_id}",
                    verbatim_excerpt=(
                        f"operation={mfa_ev.get('operation')} device_name={dev or '<empty>'} "
                        f"dormancy_min={dormancy_min:.0f}"
                    ),
                )
            )
        return out

    def _detect_llm_inbox_sweep(
        self,
        artifact: ArtifactRecord,
        events: list[dict[str, Any]],
    ) -> list[EvidenceRecord]:
        mail_ops = {"mailitemsaccessed", "searchqueryinitiated"}
        mail_evts: list[tuple[datetime, dict[str, Any]]] = []
        for ev in events:
            if str(ev.get("operation") or "").lower() in mail_ops:
                dt = _parse_utc(str(ev.get("timestamp_utc") or ""))
                if dt is not None:
                    mail_evts.append((dt, ev))
        if not mail_evts:
            return []

        mail_evts.sort(key=lambda pair: pair[0])
        total_items = sum(int(ev.get("items_accessed") or 0) for _, ev in mail_evts)
        latencies_ms = [float(ev["latency_ms"]) for _, ev in mail_evts if ev.get("latency_ms") is not None]
        deltas_ms = [
            (mail_evts[i + 1][0] - mail_evts[i][0]).total_seconds() * 1000.0
            for i in range(len(mail_evts) - 1)
        ]

        mean_gap_ms: float | None = None
        if latencies_ms:
            mean_gap_ms = sum(latencies_ms) / len(latencies_ms)
        elif deltas_ms:
            mean_gap_ms = sum(deltas_ms) / len(deltas_ms)

        is_machine_speed = mean_gap_ms is not None and mean_gap_ms < 2000.0
        has_volume = total_items >= 40 or len(mail_evts) >= 3
        if not (is_machine_speed and has_volume):
            return []

        queries = " ".join(str(ev.get("query_text") or "") for _, ev in mail_evts)
        has_fin_keywords = bool(FINANCIAL_KEYWORDS_RE.search(queries))
        val = "machine_speed_llm_inbox_sweep" if has_fin_keywords else "machine_speed_inbox_sweep"
        first_id = str(mail_evts[0][1].get("event_id") or "mail0")
        last_id = str(mail_evts[-1][1].get("event_id") or "mailN")
        return [
            EvidenceRecord.build(
                artifact_id=artifact.artifact_id,
                module=self.module_name,
                stage="stage_5_post_auth_automation",
                invariant_id="INV_POSTAUTH_LLM_INBOX_SWEEP",
                invariant_family="post_auth_cadence",
                value_norm=val,
                raw_locator=f"telemetry:event_{first_id}..event_{last_id}",
                verbatim_excerpt=(
                    f"events={len(mail_evts)} items={total_items} "
                    f"mean_gap_ms={mean_gap_ms:.0f} fin_keywords={has_fin_keywords}"
                ),
            )
        ]
