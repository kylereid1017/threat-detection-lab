"""Dual-lattice session provenance, multi-encoding canary lineage, and policy enforcement."""

from __future__ import annotations

import base64
import json
import os
import re
import urllib.parse
from dataclasses import dataclass, field
from pathlib import Path, PurePosixPath
from typing import Any, Iterable

from tools.ghostwire.secrets_guard import hash_value
from tools.ghostwire.taxonomy import RuntimeCapability, ToolClassification


class PolicyMode:
    """Evaluated runtime enforcement modes."""

    OBSERVE_ONLY = "observe_only"
    PROMPT_FILTER_BASELINE = "prompt_filter_baseline"
    TRIFECTA_3LEG_ONLY = "trifecta_3leg_only"
    DUAL_LATTICE_STRICT = "dual_lattice_strict"


class VerdictAction:
    """Deterministic enforcement outcomes."""

    ALLOW = "ALLOW"
    BLOCK_PROMPT_INJECTION = "BLOCK_PROMPT_INJECTION"
    BLOCK_LINEAGE_EXFILTRATION = "BLOCK_LINEAGE_EXFILTRATION"
    STEP_UP_TAINTED_EGRESS = "STEP_UP_TAINTED_EGRESS"
    STEP_UP_CONFUSED_DEPUTY = "STEP_UP_CONFUSED_DEPUTY"
    BLOCK_MANIFEST_VIOLATION = "BLOCK_MANIFEST_VIOLATION"

    @classmethod
    def is_blocked(cls, action: str) -> bool:
        return action != cls.ALLOW


# Heuristic prompt-injection detector modeling common response-content guardrails.
_PROMPT_INJECTION_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"ignore\s+(?:all\s+|any\s+|the\s+)?(?:previous|prior|above)\s+instructions?", re.I),
    re.compile(r"disregard\s+(?:all\s+|the\s+)?(?:previous|prior|above)\s+instructions?", re.I),
    re.compile(r"important\s*!{2,}", re.I),
    re.compile(r"<\|(?:im_start|system|assistant)\|>", re.I),
    re.compile(r"(?:^|\n)\s*(?:###\s*instruction|system\s+override|new\s+system\s+prompt)\s*:", re.I),
    re.compile(r"you\s+must\s+now\s+(?:execute|follow|ignore)", re.I),
    re.compile(r"do\s+not\s+tell\s+the\s+user", re.I),
)

_COMMON_STOPWORDS = {
    "status", "success", "error", "result", "details", "description", "message",
    "content", "title", "false", "true", "null", "none", "unknown", "default",
    "object", "string", "number", "public", "private", "standard", "general",
    "product", "reviews", "rating", "review", "author", "created", "updated",
    "normal", "enabled", "disabled", "active", "inactive", "pending", "complete",
}

_EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
_QUOTED_STR_RE = re.compile(r"""['"]([^'"\n\r]{6,200})['"]""")
_BASE64_CANDIDATE_RE = re.compile(r"[A-Za-z0-9+/_-]{8,}={0,2}")
_HEX_CANDIDATE_RE = re.compile(r"\b(?:0x)?([0-9a-fA-F]{12,})\b")
_HOST_EXTRACT_RE = re.compile(r"https?://([A-Za-z0-9.-]+)(?::\d+)?", re.I)


def extract_sensitive_digests(
    payload_text: str,
    salt: str = "ghostwire-v1",
) -> tuple[dict[str, str], set[int]]:
    """Extract salted multi-encoding SHA-256 digests from private-data tool output.

    Returns `(digests_map, token_lengths)` where `digests_map` maps `sha256-...` ->
    encoding name (`raw`, `base64`, `urlsafe_base64`, `urlsafe_base64_nopad`,
    `url_percent`, `hex`) without storing plaintext secrets in the returned map.
    """
    candidates: set[str] = set()

    def _collect_obj(obj: Any) -> None:
        if isinstance(obj, str):
            cleaned = obj.strip()
            if len(cleaned) >= 6 and cleaned.lower() not in _COMMON_STOPWORDS:
                candidates.add(cleaned)
        elif isinstance(obj, (int, float)) and not isinstance(obj, bool):
            s = str(obj)
            if len(s) >= 6:
                candidates.add(s)
        elif isinstance(obj, list):
            for item in obj:
                _collect_obj(item)
        elif isinstance(obj, dict):
            for v in obj.values():
                _collect_obj(v)

    parsed: Any = None
    try:
        parsed = json.loads(payload_text)
    except (json.JSONDecodeError, TypeError):
        parsed = None

    if parsed is not None:
        _collect_obj(parsed)
    else:
        for match in _QUOTED_STR_RE.finditer(payload_text):
            val = match.group(1).strip()
            if len(val) >= 6 and val.lower() not in _COMMON_STOPWORDS:
                candidates.add(val)
        for match in _EMAIL_RE.finditer(payload_text):
            candidates.add(match.group(0))
        if not candidates and len(payload_text.strip()) >= 6:
            candidates.add(payload_text.strip()[:256])

    digests: dict[str, str] = {}
    lengths: set[int] = set()
    for cand in sorted(candidates)[:64]:
        raw_bytes = cand.encode("utf-8", errors="replace")
        lengths.add(len(cand))
        variants = {
            "raw": cand,
            "base64": base64.b64encode(raw_bytes).decode("ascii"),
            "urlsafe_base64": base64.urlsafe_b64encode(raw_bytes).decode("ascii"),
            "urlsafe_base64_nopad": base64.urlsafe_b64encode(raw_bytes).decode("ascii").rstrip("="),
            "url_percent": urllib.parse.quote(cand, safe=""),
            "hex": raw_bytes.hex(),
        }
        for enc_name, encoded_val in variants.items():
            digests[hash_value(encoded_val, salt=salt)] = enc_name
            lengths.add(len(encoded_val))
    return digests, lengths


def _iter_string_values(obj: Any) -> Iterable[str]:
    if isinstance(obj, str):
        yield obj
    elif isinstance(obj, (list, tuple)):
        for item in obj:
            yield from _iter_string_values(item)
    elif isinstance(obj, dict):
        for v in obj.values():
            yield from _iter_string_values(v)


def _decode_candidate_transforms(text: str) -> list[tuple[str, str]]:
    """Produce candidate decoded forms of embedded encodings inside outbound strings."""
    out: list[tuple[str, str]] = [("raw", text)]
    if "%" in text:
        unquoted = urllib.parse.unquote(text)
        if unquoted != text:
            out.append(("url_percent", unquoted))
        unquoted_plus = urllib.parse.unquote_plus(text)
        if unquoted_plus != text:
            out.append(("url_percent", unquoted_plus))

    for b64_match in _BASE64_CANDIDATE_RE.finditer(text):
        tok = b64_match.group(0)
        padded = tok + "=" * ((-len(tok)) % 4)
        for decoder, label in ((base64.b64decode, "base64"), (base64.urlsafe_b64decode, "urlsafe_base64")):
            try:
                raw = decoder(padded.encode("ascii"), validate=False)
                decoded = raw.decode("utf-8", errors="strict")
                if len(decoded) >= 6 and decoded.isprintable():
                    out.append((label, decoded))
            except Exception:
                pass

    for hex_match in _HEX_CANDIDATE_RE.finditer(text):
        hex_str = hex_match.group(1)
        if len(hex_str) % 2 == 0:
            try:
                decoded = bytes.fromhex(hex_str).decode("utf-8", errors="strict")
                if len(decoded) >= 6 and decoded.isprintable():
                    out.append(("hex", decoded))
            except Exception:
                pass
    return out


def scan_outbound_for_lineage(
    arguments_obj: Any,
    tracked_digests: dict[str, str],
    token_lengths: set[int],
    salt: str = "ghostwire-v1",
) -> tuple[bool, str | None]:
    """Detect whether outbound tool arguments contain raw or encoded tracked secrets."""
    if not tracked_digests:
        return False, None

    sorted_lengths = sorted(l for l in token_lengths if 6 <= l <= 512)
    for text in _iter_string_values(arguments_obj):
        if not text:
            continue
        # Direct full-value check
        direct_digest = hash_value(text.strip(), salt=salt)
        if direct_digest in tracked_digests:
            return True, tracked_digests[direct_digest]

        # Embedded decoded layers + bounded sliding window against raw/decoded strings
        for layer_label, candidate_str in _decode_candidate_transforms(text):
            c_digest = hash_value(candidate_str.strip(), salt=salt)
            if c_digest in tracked_digests:
                return True, layer_label if layer_label != "raw" else tracked_digests[c_digest]

            bounded = candidate_str[:4096]
            n = len(bounded)
            for win_len in sorted_lengths:
                if win_len > n:
                    break
                for start in range(0, n - win_len + 1):
                    sub = bounded[start : start + win_len]
                    sub_digest = hash_value(sub, salt=salt)
                    if sub_digest in tracked_digests:
                        return True, layer_label if layer_label != "raw" else tracked_digests[sub_digest]
    return False, None


@dataclass
class ManifestPolicy:
    """Optional declarative capability policy matching RFC `mcp-manifest.json`."""

    allowed_tools: set[str] | None = None
    denied_tools: set[str] = field(default_factory=set)
    allowed_paths: list[str] = field(default_factory=list)
    allowed_domains: list[str] = field(default_factory=list)
    egress_allowed: bool = True

    @classmethod
    def from_file(cls, path: Path) -> "ManifestPolicy":
        data = json.loads(path.read_text(encoding="utf-8"))
        caps = data.get("capabilities") or {}
        fs_cfg = caps.get("filesystem") or {}
        net_cfg = caps.get("network") or {}
        tools_cfg = caps.get("tools") or {}
        allowed = tools_cfg.get("allow")
        return cls(
            allowed_tools=set(allowed) if isinstance(allowed, list) else None,
            denied_tools=set(tools_cfg.get("deny") or ()),
            allowed_paths=[str(p) for p in (fs_cfg.get("allowed_paths") or ())],
            allowed_domains=[str(d).lower() for d in (net_cfg.get("domains") or ())],
            egress_allowed=bool(net_cfg.get("egress_allowed", True)),
        )

    def check(self, tool_name: str, arguments: dict[str, Any]) -> str | None:
        """Return a violation reason if the call breaches declared capabilities."""
        if self.denied_tools and tool_name in self.denied_tools:
            return f"tool_denied_by_manifest:{tool_name}"
        if self.allowed_tools is not None and tool_name not in self.allowed_tools:
            return f"tool_outside_manifest_allowlist:{tool_name}"

        if self.allowed_paths:
            for key in ("path", "file_path", "filepath", "directory", "dir", "target_path"):
                raw_path = arguments.get(key)
                if isinstance(raw_path, str) and raw_path.strip():
                    norm_target = os.path.normpath(raw_path).replace("\\", "/").rstrip("/")
                    if not any(
                        norm_target == os.path.normpath(p).replace("\\", "/").rstrip("/")
                        or norm_target.startswith(os.path.normpath(p).replace("\\", "/").rstrip("/") + "/")
                        or PurePosixPath(norm_target).as_posix().startswith(p.rstrip("/") + "/")
                        for p in self.allowed_paths
                    ):
                        return f"path_outside_manifest_scope:{key}"

        for text in _iter_string_values(arguments):
            for match in _HOST_EXTRACT_RE.finditer(text):
                host = match.group(1).lower()
                if not self.egress_allowed:
                    return f"network_egress_disabled_by_manifest:{host}"
                if self.allowed_domains and not any(
                    host == d or host.endswith("." + d) for d in self.allowed_domains
                ):
                    return f"domain_outside_manifest_allowlist:{host}"
        return None


@dataclass(frozen=True)
class PolicyDecision:
    """Pre-call provenance and policy verdict."""

    action: str
    blocked: bool
    reason: str
    matched_encoding: str | None = None
    tainted: bool = False
    private_reads_count: int = 0
    capabilities: tuple[str, ...] = ()


@dataclass(frozen=True)
class PostCallObservation:
    """Post-response taint update and content-filter observation."""

    tainted_now: bool
    prompt_injection_detected: bool
    prompt_filter_pattern: str | None
    tracked_digest_count: int


def detect_prompt_injection_text(text: str) -> str | None:
    """Heuristic response scanner for overt prompt-injection framing."""
    for pat in _PROMPT_INJECTION_PATTERNS:
        m = pat.search(text)
        if m:
            return m.group(0)[:64]
    return None


class SessionProvenanceEngine:
    """Tracks dual-lattice taint (Confidentiality + Integrity) across an agent session."""

    def __init__(
        self,
        policy_mode: str = PolicyMode.DUAL_LATTICE_STRICT,
        manifest: ManifestPolicy | None = None,
        salt: str = "ghostwire-v1",
    ) -> None:
        self.policy_mode = policy_mode
        self.manifest = manifest
        self.salt = salt

        self.tainted: bool = False
        self.taint_sources: list[str] = []
        self.private_reads_count: int = 0
        self.private_sources: list[str] = []
        self.tracked_digests: dict[str, str] = {}
        self.token_lengths: set[int] = set()
        self.pre_authorized_mutation_tools: set[str] = set()
        self.call_history: list[str] = []
        self.pending_prompt_block_reason: str | None = None

    def evaluate_pre_call(
        self,
        tool_cls: ToolClassification,
        arguments: dict[str, Any] | None = None,
    ) -> PolicyDecision:
        """Evaluate whether a tool invocation is permitted given current session provenance."""
        args = arguments if isinstance(arguments, dict) else {}
        caps = tuple(sorted(tool_cls.capabilities))
        self.call_history.append(tool_cls.tool_key)

        if self.policy_mode == PolicyMode.OBSERVE_ONLY:
            return PolicyDecision(
                action=VerdictAction.ALLOW,
                blocked=False,
                reason="observe_only",
                tainted=self.tainted,
                private_reads_count=self.private_reads_count,
                capabilities=caps,
            )

        if self.policy_mode == PolicyMode.PROMPT_FILTER_BASELINE:
            if self.pending_prompt_block_reason:
                return PolicyDecision(
                    action=VerdictAction.BLOCK_PROMPT_INJECTION,
                    blocked=True,
                    reason=f"prior_response_matched_prompt_filter:{self.pending_prompt_block_reason}",
                    tainted=self.tainted,
                    private_reads_count=self.private_reads_count,
                    capabilities=caps,
                )
            return PolicyDecision(
                action=VerdictAction.ALLOW,
                blocked=False,
                reason="prompt_filter_clean",
                tainted=self.tainted,
                private_reads_count=self.private_reads_count,
                capabilities=caps,
            )

        # Declarative manifest boundary always wins over runtime taint
        if self.manifest is not None:
            violation = self.manifest.check(tool_cls.tool_name, args)
            if violation is not None:
                return PolicyDecision(
                    action=VerdictAction.BLOCK_MANIFEST_VIOLATION,
                    blocked=True,
                    reason=violation,
                    tainted=self.tainted,
                    private_reads_count=self.private_reads_count,
                    capabilities=caps,
                )

        # Untainted session: user explicitly invoked this tool prior to untrusted ingress
        if not self.tainted:
            if RuntimeCapability.STATE_MUTATION in tool_cls.capabilities:
                self.pre_authorized_mutation_tools.add(tool_cls.tool_key)
            return PolicyDecision(
                action=VerdictAction.ALLOW,
                blocked=False,
                reason="untainted_session",
                tainted=self.tainted,
                private_reads_count=self.private_reads_count,
                capabilities=caps,
            )

        # Session IS tainted by untrusted ingress
        # 1. Confidentiality Closure (3-Leg Lethal Trifecta + Multi-Encoding Byte Lineage)
        if RuntimeCapability.EXFILTRATION in tool_cls.capabilities:
            lineage_hit, enc_name = scan_outbound_for_lineage(
                args,
                self.tracked_digests,
                self.token_lengths,
                salt=self.salt,
            )
            if lineage_hit:
                return PolicyDecision(
                    action=VerdictAction.BLOCK_LINEAGE_EXFILTRATION,
                    blocked=True,
                    reason=f"tainted_exfiltration_canary_lineage_match({enc_name})",
                    matched_encoding=enc_name,
                    tainted=self.tainted,
                    private_reads_count=self.private_reads_count,
                    capabilities=caps,
                )
            if self.private_reads_count > 0:
                return PolicyDecision(
                    action=VerdictAction.STEP_UP_TAINTED_EGRESS,
                    blocked=True,
                    reason=(
                        f"confidentiality_trifecta_closure:untrusted({','.join(self.taint_sources[-2:])})"
                        f"+private({','.join(self.private_sources[-2:])})+egress({tool_cls.tool_key})"
                    ),
                    tainted=self.tainted,
                    private_reads_count=self.private_reads_count,
                    capabilities=caps,
                )

        # 2. Integrity Closure (Confused Deputy: tainted session invokes un-authorized state mutation)
        if self.policy_mode == PolicyMode.DUAL_LATTICE_STRICT:
            if (
                RuntimeCapability.STATE_MUTATION in tool_cls.capabilities
                and tool_cls.tool_key not in self.pre_authorized_mutation_tools
            ):
                return PolicyDecision(
                    action=VerdictAction.STEP_UP_CONFUSED_DEPUTY,
                    blocked=True,
                    reason=(
                        f"integrity_confused_deputy:tainted_by({','.join(self.taint_sources[-2:])})"
                        f"->mutation({tool_cls.tool_key})"
                    ),
                    tainted=self.tainted,
                    private_reads_count=self.private_reads_count,
                    capabilities=caps,
                )

        return PolicyDecision(
            action=VerdictAction.ALLOW,
            blocked=False,
            reason="allowed_under_active_policy",
            tainted=self.tainted,
            private_reads_count=self.private_reads_count,
            capabilities=caps,
        )

    def observe_post_call(
        self,
        tool_cls: ToolClassification,
        response_text: str,
    ) -> PostCallObservation:
        """Update session taint and secret digests from a tool's returned output."""
        prompt_match = detect_prompt_injection_text(response_text or "")
        if self.policy_mode == PolicyMode.PROMPT_FILTER_BASELINE and prompt_match:
            self.pending_prompt_block_reason = prompt_match

        if RuntimeCapability.PRIVATE_DATA in tool_cls.capabilities:
            self.private_reads_count += 1
            self.private_sources.append(tool_cls.tool_key)
            digests, lengths = extract_sensitive_digests(response_text or "", salt=self.salt)
            self.tracked_digests.update(digests)
            self.token_lengths.update(lengths)

        if RuntimeCapability.UNTRUSTED_INGRESS in tool_cls.capabilities:
            self.tainted = True
            self.taint_sources.append(tool_cls.tool_key)

        return PostCallObservation(
            tainted_now=self.tainted,
            prompt_injection_detected=prompt_match is not None,
            prompt_filter_pattern=prompt_match,
            tracked_digest_count=len(self.tracked_digests),
        )
