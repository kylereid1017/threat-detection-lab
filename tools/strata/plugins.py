"""Cooperative invariant plugin registry and reference threat-hunting plugins."""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Callable

from tools.strata.luredna import (
    BOUNDARY_PARAM_RE,
    GOLANG_HEX60_RE,
    PHPMAILER_B1_MD5_RE,
    PYTHON_10DIGIT_RE,
    PYTHON_19DIGIT_RE,
    _locate_header_spans,
)
from tools.strata.models import ArtifactRecord, EvidenceRecord

ZERO_PAD_MID_RE = re.compile(r"^<0000[0-9a-f]{8}\$0000[0-9a-f]{4}\$0000[0-9a-f]{4}@", re.IGNORECASE)
OE_HEX_MID_RE = re.compile(r"^<[0-9a-f]{12}\$[0-9a-f]{8}\$[0-9a-f]{8}@[a-z]{5,8}>$", re.IGNORECASE)
PY_MAKE_MSGID_RE = re.compile(r"^<\d{11,14}\.\d{1,8}\.\d{15,21}@[^>]+>$")
MD5_HEX32_MID_RE = re.compile(r"^<([0-9a-f]{32})@[^>]+>$")
TS14_HEX16_MID_RE = re.compile(r"^<\d{14}\.[0-9A-F]{16}@[^>]+>$")
TS14_HEX10_DASH_MID_RE = re.compile(r"^<\d{14}[0-9A-F]{10}-[0-9A-F]{10}@[^>]+>$")
AUTOGEN_JAVA_MID_RE = re.compile(r"^<autogen-java-[0-9a-f-]{36}@[^>]+>$", re.IGNORECASE)
BODY_PHP_B1_RE = re.compile(r"--(b[12]_([0-9a-f]{32}))\b")
SECATT_BOUNDARY_RE = re.compile(r'boundary\s*=\s*"?(===_SecAtt_000_[a-z]{10,20})"?', re.IGNORECASE)

SVG_ACTIVE_REDIRECT_RE = re.compile(
    r"<svg\b[^>]*\bonload\s*=|<svg\b[\s\S]{0,1500}?(?:onload\s*=|location\.href|window\.location)",
    re.IGNORECASE,
)
OAUTH_REDIRECT_RE = re.compile(
    r"redirect_uri=(https?%3A%2F%2F|https?%253A%252F%252F)[^\s\"'<>]{4,200}",
    re.IGNORECASE,
)


@dataclass(frozen=True)
class PluginSpec:
    """Metadata and callable for a cooperative STRATA invariant plugin."""

    plugin_id: str
    module: str
    invariant_family: str
    description: str
    author: str
    fn: Callable[[ArtifactRecord], list[EvidenceRecord]]


class InvariantPluginRegistry:
    """Modular registry allowing analysts to co-author deterministic invariants."""

    def __init__(self) -> None:
        self._plugins: dict[str, PluginSpec] = {}

    def register(
        self,
        plugin_id: str,
        *,
        module: str,
        invariant_family: str,
        description: str,
        author: str = "cooperative_analyst",
    ) -> Callable[[Callable[[ArtifactRecord], list[EvidenceRecord]]], Callable[[ArtifactRecord], list[EvidenceRecord]]]:
        """Decorator registering a deterministic extractor plugin."""
        if module not in ("luredna", "gatelens", "ghosttrace"):
            raise ValueError(f"Unsupported STRATA module: {module}")

        def _decorator(
            fn: Callable[[ArtifactRecord], list[EvidenceRecord]],
        ) -> Callable[[ArtifactRecord], list[EvidenceRecord]]:
            self._plugins[plugin_id] = PluginSpec(
                plugin_id=plugin_id,
                module=module,
                invariant_family=invariant_family,
                description=description,
                author=author,
                fn=fn,
            )
            return fn

        return _decorator

    def run_for_module(self, module: str, artifact: ArtifactRecord) -> list[EvidenceRecord]:
        """Execute all plugins targeting module and enforce provenance & secret checks."""
        collected: list[EvidenceRecord] = []
        for spec in self._plugins.values():
            if spec.module != module:
                continue
            produced = spec.fn(artifact)
            for rec in produced:
                if not rec.raw_locator.strip():
                    raise ValueError(f"Plugin {spec.plugin_id} emitted empty raw_locator")
                rec.to_dict()  # enforces assert_no_raw_secrets
                collected.append(rec)
        return collected

    def list_plugins(self) -> list[dict[str, str]]:
        """Return metadata dictionaries for every registered plugin."""
        return [
            {
                "plugin_id": spec.plugin_id,
                "module": spec.module,
                "invariant_family": spec.invariant_family,
                "description": spec.description,
                "author": spec.author,
            }
            for spec in self._plugins.values()
        ]

    @classmethod
    def default_registry(cls) -> "InvariantPluginRegistry":
        """Build the default cooperative registry with built-in reference plugins."""
        registry = cls()

        @registry.register(
            "PLUGIN_FORGED_MAILER_ANOMALY",
            module="luredna",
            invariant_family="mailer_header",
            description="Detects forged X-Mailer strings, X-MSMail-Priority contradictions, and SecAtt MIME boundaries.",
            author="strata_core",
        )
        def _forged_mailer_plugin(artifact: ArtifactRecord) -> list[EvidenceRecord]:
            if not artifact.raw_mime.strip():
                return []
            spans = _locate_header_spans(artifact.raw_mime)
            out: list[EvidenceRecord] = []
            xm_ent = spans.get("x-mailer")
            if xm_ent:
                xm, start_l, end_l = xm_ent
                xm_clean = xm.strip()
                if xm_clean == "Microsoft Outlook Express":
                    out.append(
                        EvidenceRecord.build(
                            artifact_id=artifact.artifact_id,
                            module="luredna",
                            stage="stage_1_delivery",
                            invariant_id="INV_HEADER_FORGED_MAILER",
                            invariant_family="mailer_header",
                            value_norm="bare_outlook_express_no_version",
                            raw_locator=f"mime:L{start_l}-L{end_l}",
                            verbatim_excerpt=f"X-Mailer: {xm_clean}",
                        )
                    )
                elif "Outlook Express" in xm_clean and xm_clean.endswith("DM"):
                    out.append(
                        EvidenceRecord.build(
                            artifact_id=artifact.artifact_id,
                            module="luredna",
                            stage="stage_1_delivery",
                            invariant_id="INV_HEADER_FORGED_MAILER",
                            invariant_family="mailer_header",
                            value_norm="outlook_express_dm_ratware",
                            raw_locator=f"mime:L{start_l}-L{end_l}",
                            verbatim_excerpt=f"X-Mailer: {xm_clean}",
                        )
                    )
                elif xm_clean.startswith("QuickSender"):
                    out.append(
                        EvidenceRecord.build(
                            artifact_id=artifact.artifact_id,
                            module="luredna",
                            stage="stage_1_delivery",
                            invariant_id="INV_HEADER_FORGED_MAILER",
                            invariant_family="mailer_header",
                            value_norm="quicksender_bulk_engine",
                            raw_locator=f"mime:L{start_l}-L{end_l}",
                            verbatim_excerpt=f"X-Mailer: {xm_clean}",
                        )
                    )
                elif "AOL" in xm_clean and "x-msmail-priority" in spans:
                    ms_s, ms_e = spans["x-msmail-priority"][1], spans["x-msmail-priority"][2]
                    out.append(
                        EvidenceRecord.build(
                            artifact_id=artifact.artifact_id,
                            module="luredna",
                            stage="stage_1_delivery",
                            invariant_id="INV_HEADER_MAILER_PRIORITY_CONTRADICTION",
                            invariant_family="mailer_header",
                            value_norm="aol_mailer_vs_x_msmail_priority",
                            raw_locator=f"mime:L{min(start_l, ms_s)}-L{max(end_l, ms_e)}",
                            verbatim_excerpt=f"X-Mailer: {xm_clean} + X-MSMail-Priority",
                        )
                    )

            ct_ent = spans.get("content-type")
            if ct_ent:
                ct_val, ct_s, ct_e = ct_ent
                sec_m = SECATT_BOUNDARY_RE.search(ct_val)
                if sec_m:
                    out.append(
                        EvidenceRecord.build(
                            artifact_id=artifact.artifact_id,
                            module="luredna",
                            stage="stage_1_delivery",
                            invariant_id="INV_MIME_BOUNDARY_GRAMMAR",
                            invariant_family="mime_transport",
                            value_norm="secatt_000_alpha_boundary",
                            raw_locator=f"mime:L{ct_s}-L{ct_e}",
                            verbatim_excerpt=f"Content-Type: {ct_val}",
                        )
                    )
            return out

        @registry.register(
            "PLUGIN_RATWARE_MESSAGE_ID_GRAMMAR",
            module="luredna",
            invariant_family="message_id_grammar",
            description="Classifies synthetic ratware, stdlib Python, MD5, and Java autogen Message-ID patterns.",
            author="strata_core",
        )
        def _ratware_msgid_plugin(artifact: ArtifactRecord) -> list[EvidenceRecord]:
            if not artifact.raw_mime.strip():
                return []
            spans = _locate_header_spans(artifact.raw_mime)
            mid_ent = spans.get("message-id")
            if not mid_ent:
                return []
            mid, start_l, end_l = mid_ent
            mid_clean = mid.strip()
            patterns: tuple[tuple[re.Pattern[str], str], ...] = (
                (ZERO_PAD_MID_RE, "zero_padded_dollar_hex_msgid"),
                (OE_HEX_MID_RE, "oe_hex_short_host_msgid"),
                (PY_MAKE_MSGID_RE, "python_stdlib_make_msgid"),
                (MD5_HEX32_MID_RE, "md5_hex32_localpart_msgid"),
                (TS14_HEX16_MID_RE, "timestamp14_hex16_msgid"),
                (TS14_HEX10_DASH_MID_RE, "timestamp14_hex10_dash_hex10_msgid"),
                (AUTOGEN_JAVA_MID_RE, "autogen_java_uuid_msgid"),
            )
            for rx, norm_val in patterns:
                if rx.match(mid_clean):
                    return [
                        EvidenceRecord.build(
                            artifact_id=artifact.artifact_id,
                            module="luredna",
                            stage="stage_1_delivery",
                            invariant_id="INV_MESSAGE_ID_RATWARE_GRAMMAR",
                            invariant_family="message_id_grammar",
                            value_norm=norm_val,
                            raw_locator=f"mime:L{start_l}-L{end_l}",
                            verbatim_excerpt=f"Message-ID: {mid_clean}",
                        )
                    ]
            return []

        @registry.register(
            "PLUGIN_MODERN_SERIALIZER_AND_AUTH_PARADOX",
            module="luredna",
            invariant_family="auth_paradox",
            description="Detects coupled PHPMailer boundary-to-Message-ID hashes and SPF/DKIM/M365 relay paradoxes.",
            author="strata_core",
        )
        def _modern_paradox_plugin(artifact: ArtifactRecord) -> list[EvidenceRecord]:
            if not artifact.raw_mime.strip():
                return []
            spans = _locate_header_spans(artifact.raw_mime)
            out: list[EvidenceRecord] = []
            hdr_block = artifact.raw_mime.split("\n\n", 1)[0].split("\r\n\r\n", 1)[0]
            hdr_lower = hdr_block.lower()

            ct_ent = spans.get("content-type")
            mid_ent = spans.get("message-id")
            boundary = ""
            if ct_ent:
                bm = BOUNDARY_PARAM_RE.search(ct_ent[0])
                if bm:
                    boundary = bm.group(1).strip()

            mid_clean = mid_ent[0].strip() if mid_ent else ""
            mid_md5_m = MD5_HEX32_MID_RE.match(mid_clean)
            if mid_md5_m and mid_ent:
                mid_hex = mid_md5_m.group(1)
                b_md5_m = PHPMAILER_B1_MD5_RE.match(boundary)
                body_b_m = BODY_PHP_B1_RE.search(artifact.raw_mime[:16000])
                coupled_match = (b_md5_m and boundary.endswith(f"_{mid_hex}")) or (
                    body_b_m and body_b_m.group(2) == mid_hex
                )
                if coupled_match:
                    loc_s = min(ct_ent[1], mid_ent[1]) if ct_ent else mid_ent[1]
                    loc_e = max(ct_ent[2], mid_ent[2]) if ct_ent else mid_ent[2]
                    out.append(
                        EvidenceRecord.build(
                            artifact_id=artifact.artifact_id,
                            module="luredna",
                            stage="stage_1_delivery",
                            invariant_id="INV_COUPLED_BOUNDARY_MSGID_GRAMMAR",
                            invariant_family="mime_transport",
                            value_norm="phpmailer_coupled_md5_boundary_msgid",
                            raw_locator=f"mime:L{loc_s}-L{loc_e}",
                            verbatim_excerpt=f"boundary={boundary or body_b_m.group(1)} == Message-ID:{mid_hex}",
                        )
                    )

            serializer_tag = ""
            if PYTHON_19DIGIT_RE.match(boundary) or PYTHON_10DIGIT_RE.match(boundary) or PY_MAKE_MSGID_RE.match(mid_clean):
                serializer_tag = "python_stdlib"
            elif PHPMAILER_B1_MD5_RE.match(boundary) or mid_md5_m:
                serializer_tag = "phpmailer_md5"
            elif GOLANG_HEX60_RE.match(boundary):
                serializer_tag = "golang_multipart"
            elif AUTOGEN_JAVA_MID_RE.match(mid_clean):
                serializer_tag = "autogen_java_kit"
            elif TS14_HEX10_DASH_MID_RE.match(mid_clean):
                serializer_tag = "ts14_hex10_kit"

            if not serializer_tag:
                return out

            is_m365_relay = "outbound.protection.outlook.com" in hdr_lower or 'arc=pass ("microsoft.com' in hdr_lower
            has_spf_dkim_pass = "spf=pass" in hdr_lower and "dkim=pass" in hdr_lower
            auth_ent = spans.get("authentication-results")
            rcvd_ent = spans.get("received")
            anchor_ent = auth_ent or rcvd_ent or mid_ent or ct_ent
            loc = f"mime:L{anchor_ent[1]}-L{anchor_ent[2]}" if anchor_ent else "mime:L1-L1"

            if is_m365_relay and serializer_tag == "python_stdlib":
                out.append(
                    EvidenceRecord.build(
                        artifact_id=artifact.artifact_id,
                        module="luredna",
                        stage="stage_1_delivery",
                        invariant_id="INV_AUTH_RELAY_SERIALIZER_PARADOX",
                        invariant_family="auth_paradox",
                        value_norm="m365_relay_vs_python_stdlib_serializer",
                        raw_locator=loc,
                        verbatim_excerpt=f"M365 relay contradicted by {serializer_tag} serializer",
                    )
                )
            elif has_spf_dkim_pass:
                out.append(
                    EvidenceRecord.build(
                        artifact_id=artifact.artifact_id,
                        module="luredna",
                        stage="stage_1_delivery",
                        invariant_id="INV_AUTH_RELAY_SERIALIZER_PARADOX",
                        invariant_family="auth_paradox",
                        value_norm=f"spf_dkim_pass_with_{serializer_tag}",
                        raw_locator=loc,
                        verbatim_excerpt=f"spf=pass dkim=pass with {serializer_tag} serializer",
                    )
                )
            return out

        @registry.register(
            "PLUGIN_SVG_AND_OAUTH_REDIRECT",
            module="gatelens",
            invariant_family="redirect_choreography",
            description="Detects active-script SVG attachments and encoded OAuth redirect_uri chains.",
            author="strata_core",
        )
        def _svg_oauth_plugin(artifact: ArtifactRecord) -> list[EvidenceRecord]:
            text = artifact.raw_html_js
            if not text.strip():
                return []
            out: list[EvidenceRecord] = []
            svg_m = SVG_ACTIVE_REDIRECT_RE.search(text)
            if svg_m:
                b_start = len(text[: svg_m.start()].encode("utf-8", errors="replace"))
                b_end = len(text[: svg_m.end()].encode("utf-8", errors="replace"))
                out.append(
                    EvidenceRecord.build(
                        artifact_id=artifact.artifact_id,
                        module="gatelens",
                        stage="stage_2_gate_cloaking",
                        invariant_id="INV_SVG_ACTIVE_REDIRECT",
                        invariant_family="redirect_choreography",
                        value_norm="svg_inline_script_redirect",
                        raw_locator=f"js:byte_{b_start}..{b_end}",
                        verbatim_excerpt=svg_m.group(0),
                    )
                )
            oauth_m = OAUTH_REDIRECT_RE.search(text)
            if oauth_m:
                b_start = len(text[: oauth_m.start()].encode("utf-8", errors="replace"))
                b_end = len(text[: oauth_m.end()].encode("utf-8", errors="replace"))
                val = (
                    "oauth_double_encoded_redirect"
                    if "%253a" in oauth_m.group(1).lower()
                    else "oauth_encoded_redirect_uri"
                )
                out.append(
                    EvidenceRecord.build(
                        artifact_id=artifact.artifact_id,
                        module="gatelens",
                        stage="stage_2_gate_cloaking",
                        invariant_id="INV_OAUTH_REDIRECT_CHAIN",
                        invariant_family="redirect_choreography",
                        value_norm=val,
                        raw_locator=f"js:byte_{b_start}..{b_end}",
                        verbatim_excerpt=oauth_m.group(0),
                    )
                )
            return out

        return registry
