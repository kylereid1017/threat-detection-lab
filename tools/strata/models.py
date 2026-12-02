"""Canonical data models and secret-leak guards for Project STRATA."""

from __future__ import annotations

import hashlib
import json
import re
from dataclasses import asdict, dataclass, field
from typing import Any

COLLECTOR_VERSION = "1.0.0"

SECRET_PATTERNS: dict[str, re.Pattern[str]] = {
    "jwt": re.compile(r"eyJ[A-Za-z0-9_-]{6,}\.[A-Za-z0-9_-]{6,}\.[A-Za-z0-9_-]{6,}"),
    "telegram_bot_token": re.compile(r"(?<!\d)\d{6,12}:[A-Za-z0-9_-]{20,}\b"),
    "discord_webhook": re.compile(
        r"https?://(?:discord|discordapp)\.com/api/webhooks/\d{15,25}/[A-Za-z0-9_-]{20,}",
        re.IGNORECASE,
    ),
    "aws_access_key": re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
    "private_key": re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----"),
}


class SecretLeakError(RuntimeError):
    """Raised when unhashed secret-shaped tokens appear in STRATA output."""


def hash_secret(raw: str | bytes) -> str:
    """Hash a secret or PII token deterministically using SHA-256."""
    payload = raw.encode("utf-8", errors="replace") if isinstance(raw, str) else raw
    digest = hashlib.sha256(payload).hexdigest()
    return f"sha256:{digest[:16]}"


def secret_shapes_present(text: str) -> list[str]:
    """Return names of any secret-shaped patterns present in text."""
    return [name for name, pattern in SECRET_PATTERNS.items() if pattern.search(text)]


def assert_no_raw_secrets(text: str, context: str = "record") -> None:
    """Raise SecretLeakError if any raw secret pattern is detected."""
    found = secret_shapes_present(text)
    if found:
        raise SecretLeakError(
            f"Refusing to emit {context}: raw secret shape(s) detected: {', '.join(sorted(found))}"
        )


def redact_secrets_in_excerpt(text: str, max_len: int = 220) -> str:
    """Replace any secret-shaped matches in a verbatim excerpt with deterministic hashes."""
    redacted = text
    for shape_name, pattern in SECRET_PATTERNS.items():
        redacted = pattern.sub(
            lambda m, shape=shape_name: f"<REDACTED:{shape}:{hash_secret(m.group(0))}>",
            redacted,
        )
    collapsed = " ".join(redacted.split())
    if len(collapsed) > max_len:
        return collapsed[: max_len - 3] + "..."
    return collapsed


@dataclass
class ArtifactRecord:
    """Normalized multi-stage or single-stage artifact submitted to STRATA."""

    artifact_id: str
    artifact_type: str  # email_mime | web_gate_html_js | identity_event_stream | multi_stage_bundle
    timestamp_utc: str
    lure_theme: str = "unknown"
    kit_version: str = "unknown"
    ground_truth_campaign: str = ""
    raw_mime: str = ""
    raw_html_js: str = ""
    identity_events: list[dict[str, Any]] = field(default_factory=list)


@dataclass
class EvidenceRecord:
    """Glass-box evidence atom linking an artifact to a normalized invariant."""

    record_id: str
    artifact_id: str
    module: str
    stage: str
    invariant_id: str
    invariant_family: str
    value_norm: str
    raw_locator: str
    verbatim_excerpt: str
    benign_prevalence: float = 0.0
    rarity_weight: float = 0.0
    suppressed_supernode: bool = False
    collector_version: str = COLLECTOR_VERSION

    @classmethod
    def build(
        cls,
        *,
        artifact_id: str,
        module: str,
        stage: str,
        invariant_id: str,
        invariant_family: str,
        value_norm: str,
        raw_locator: str,
        verbatim_excerpt: str,
        collector_version: str = COLLECTOR_VERSION,
    ) -> "EvidenceRecord":
        """Construct an EvidenceRecord with deterministic ID and sanitized excerpt."""
        if not raw_locator.strip():
            raise ValueError("raw_locator must be non-empty for glass-box provenance")
        assert_no_raw_secrets(value_norm, context=f"value_norm({invariant_id})")
        clean_excerpt = redact_secrets_in_excerpt(verbatim_excerpt)
        if not clean_excerpt:
            clean_excerpt = "<empty>"
        key_material = f"{artifact_id}|{module}|{invariant_id}|{value_norm}|{raw_locator}"
        record_id = hashlib.sha256(key_material.encode("utf-8")).hexdigest()[:16]
        return cls(
            record_id=record_id,
            artifact_id=artifact_id,
            module=module,
            stage=stage,
            invariant_id=invariant_id,
            invariant_family=invariant_family,
            value_norm=value_norm,
            raw_locator=raw_locator,
            verbatim_excerpt=clean_excerpt,
            collector_version=collector_version,
        )

    @property
    def node_key(self) -> tuple[str, str]:
        """Return the canonical bipartite invariant node identifier."""
        return (self.invariant_id, self.value_norm)

    def to_dict(self) -> dict[str, Any]:
        """Serialize record after verifying no unhashed secrets are present."""
        payload = asdict(self)
        assert_no_raw_secrets(
            json.dumps(payload, sort_keys=True),
            context=f"EvidenceRecord:{self.record_id}",
        )
        return payload

    def to_json(self) -> str:
        """Serialize record as deterministic JSON after secret validation."""
        return json.dumps(self.to_dict(), sort_keys=True)
