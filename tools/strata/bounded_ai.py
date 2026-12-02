"""Citation-verified bounded-AI de-obfuscator and deterministic hallucination gate."""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any, Iterable

from tools.strata.models import ArtifactRecord, EvidenceRecord

ALLOWED_AI_INVARIANTS: dict[str, tuple[str, str, tuple[str, ...]]] = {
    "INV_GATE_CSS_HONEYPOT_TRAP": ("stage_2_gate_cloaking", "gate_evasion", ("hp-trap", "honeypot")),
    "INV_GATE_ASN_GEO_LOOKUP": ("stage_2_gate_cloaking", "gate_evasion", ("ipapi.is", "ipinfo.io", "ip-api.com")),
    "INV_GATE_ISTRUSTED_HMAC_POW": ("stage_2_gate_cloaking", "gate_evasion", ("istrusted", "hmac", "subtle.sign")),
    "INV_GATE_PAGEVALIDATOR_BEHAVIOR_CLASS": (
        "stage_2_gate_cloaking",
        "gate_evasion",
        ("pagevalidator", "webdriver", "mousemove"),
    ),
    "INV_GATE_WEBCRYPTO_AES_GCM_WORKER": (
        "stage_2_gate_cloaking",
        "client_crypto",
        ("subtle.decrypt", "aes-gcm"),
    ),
    "INV_AUTH_FLOW_MODE": (
        "stage_3_harvester_sink",
        "auth_abuse",
        ("devicecode", "devicelogin", "estsauth"),
    ),
    "INV_PANEL_ARCHITECTURE_SIGNATURE": (
        "stage_3_harvester_sink",
        "exfil_sink",
        ("mailvault", "refresh_token_valid", "crown"),
    ),
}

STRING_ARRAY_DECL_RE = re.compile(
    r"\b(?:const|let|var)\s+(_0x[A-Za-z0-9_]+)\s*=\s*\[([\s\S]{1,8000}?)\]\s*;",
)
STRING_LITERAL_RE = re.compile(r"""(['"])((?:\\.|(?!\1).)*)\1""")
ARRAY_LOOKUP_RE = re.compile(r"\b(_0x[A-Za-z0-9_]+)\[\s*(0x[0-9a-fA-F]+|\d+)\s*\]")

DEOBFUSCATION_RULES: tuple[tuple[str, str, tuple[str, ...]], ...] = (
    ("INV_GATE_CSS_HONEYPOT_TRAP", "css_hp_trap", ("hp-trap",)),
    ("INV_GATE_ASN_GEO_LOOKUP", "asn_lookup:ipapi.is", ("ipapi.is",)),
    ("INV_GATE_PAGEVALIDATOR_BEHAVIOR_CLASS", "page_validator_behavioral_telemetry", ("pagevalidator",)),
    ("INV_GATE_WEBCRYPTO_AES_GCM_WORKER", "webcrypto_aes_gcm", ("aes-gcm",)),
    ("INV_AUTH_FLOW_MODE", "device_code_oauth", ("devicecode", "devicelogin")),
    ("INV_AUTH_FLOW_MODE", "aitm_cookie_relay", ("estsauth",)),
    ("INV_PANEL_ARCHITECTURE_SIGNATURE", "refresh_token_valid_polling", ("refresh_token_valid",)),
    ("INV_PANEL_ARCHITECTURE_SIGNATURE", "mailvault_vue_outlook_clone", ("mailvault",)),
)


@dataclass
class ProposedJSInvariant:
    """Candidate JS invariant emitted by an untrusted LLM or heuristic de-obfuscator."""

    invariant_id: str
    value_norm: str
    cited_byte_start: int
    cited_byte_end: int
    cited_verbatim_substring: str
    resolved_tokens: list[str] = field(default_factory=list)
    rationale: str = ""


def verify_ai_proposals(
    artifact: ArtifactRecord,
    proposals: Iterable[ProposedJSInvariant],
) -> tuple[list[EvidenceRecord], list[dict[str, Any]]]:
    """Deterministically verify cited byte spans and evidence tokens, rejecting hallucinations."""
    raw_text = artifact.raw_html_js or ""
    raw_bytes = raw_text.encode("utf-8", errors="replace")
    raw_lower = raw_text.lower()

    verified: list[EvidenceRecord] = []
    rejections: list[dict[str, Any]] = []

    for prop in proposals:
        spec = ALLOWED_AI_INVARIANTS.get(prop.invariant_id)
        if spec is None:
            rejections.append(
                {
                    "invariant_id": prop.invariant_id,
                    "value_norm": prop.value_norm,
                    "reason": "unregistered_invariant_id",
                }
            )
            continue

        if (
            prop.cited_byte_start < 0
            or prop.cited_byte_end > len(raw_bytes)
            or prop.cited_byte_start >= prop.cited_byte_end
        ):
            rejections.append(
                {
                    "invariant_id": prop.invariant_id,
                    "value_norm": prop.value_norm,
                    "reason": "invalid_byte_span",
                }
            )
            continue

        span_text = raw_bytes[prop.cited_byte_start : prop.cited_byte_end].decode(
            "utf-8", errors="replace"
        )
        cited_sub = prop.cited_verbatim_substring
        if len(cited_sub.strip()) < 6 or cited_sub not in span_text:
            rejections.append(
                {
                    "invariant_id": prop.invariant_id,
                    "value_norm": prop.value_norm,
                    "reason": "hallucinated_citation_mismatch",
                }
            )
            continue

        stage, family, required_tokens = spec
        span_lower = span_text.lower()

        grounded_tokens = [
            tok.lower() for tok in prop.resolved_tokens if tok and tok.lower() in raw_lower
        ]
        if prop.resolved_tokens and len(grounded_tokens) != len(prop.resolved_tokens):
            rejections.append(
                {
                    "invariant_id": prop.invariant_id,
                    "value_norm": prop.value_norm,
                    "reason": "hallucinated_resolved_token",
                }
            )
            continue

        evidence_matched = any(
            req in span_lower or any(req in g_tok for g_tok in grounded_tokens)
            for req in required_tokens
        )
        if not evidence_matched:
            rejections.append(
                {
                    "invariant_id": prop.invariant_id,
                    "value_norm": prop.value_norm,
                    "reason": "citation_lacks_invariant_evidence",
                }
            )
            continue

        verified.append(
            EvidenceRecord.build(
                artifact_id=artifact.artifact_id,
                module="gatelens",
                stage=stage,
                invariant_id=prop.invariant_id,
                invariant_family=family,
                value_norm=prop.value_norm,
                raw_locator=f"js:byte_{prop.cited_byte_start}..{prop.cited_byte_end}",
                verbatim_excerpt=span_text,
            )
        )

    return verified, rejections


def deobfuscate_string_array_js(
    artifact: ArtifactRecord,
) -> tuple[list[EvidenceRecord], list[dict[str, Any]]]:
    """Resolve _0x string-array obfuscated JS references and pass through citation verifier."""
    raw_text = artifact.raw_html_js or ""
    if not raw_text.strip():
        return [], []

    tables: dict[str, list[str]] = {}
    for decl_m in STRING_ARRAY_DECL_RE.finditer(raw_text):
        var_name = decl_m.group(1)
        items = [m.group(2) for m in STRING_LITERAL_RE.finditer(decl_m.group(2))]
        if items:
            tables[var_name] = items

    if not tables:
        return [], []

    proposals: list[ProposedJSInvariant] = []
    seen: set[tuple[str, str]] = set()
    for ref_m in ARRAY_LOOKUP_RE.finditer(raw_text):
        var_name, idx_tok = ref_m.group(1), ref_m.group(2)
        arr = tables.get(var_name)
        if not arr:
            continue
        idx_val = int(idx_tok, 16) if idx_tok.lower().startswith("0x") else int(idx_tok)
        if not (0 <= idx_val < len(arr)):
            continue
        resolved = arr[idx_val]
        resolved_l = resolved.lower()

        for inv_id, val_norm, triggers in DEOBFUSCATION_RULES:
            if any(trig in resolved_l for trig in triggers):
                key = (inv_id, val_norm)
                if key in seen:
                    continue
                seen.add(key)
                b_start = len(raw_text[: ref_m.start()].encode("utf-8", errors="replace"))
                b_end = len(raw_text[: ref_m.end()].encode("utf-8", errors="replace"))
                proposals.append(
                    ProposedJSInvariant(
                        invariant_id=inv_id,
                        value_norm=val_norm,
                        cited_byte_start=b_start,
                        cited_byte_end=b_end,
                        cited_verbatim_substring=ref_m.group(0),
                        resolved_tokens=[resolved],
                        rationale=f"Resolved {ref_m.group(0)} -> {resolved!r}",
                    )
                )

    return verify_ai_proposals(artifact, proposals)
