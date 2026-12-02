"""Write-time secret-leak guard and deterministic PII/token hashing for GhostWire."""

from __future__ import annotations

import hashlib
import re
from typing import Any

SECRET_PATTERNS: dict[str, re.Pattern[str]] = {
    "aws_access_key": re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
    "github_token": re.compile(r"\bgh[pousr]_[A-Za-z0-9]{20,}\b"),
    "slack_token": re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b"),
    "api_sk_token": re.compile(r"\bsk-[A-Za-z0-9_-]{20,}\b"),
    "jwt": re.compile(r"eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}"),
    "private_key": re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----"),
}


class SecretLeakError(ValueError):
    """Raised when unredacted secret-shaped credentials appear in serialized output."""


def hash_value(raw: str | bytes, salt: str = "ghostwire-v1") -> str:
    """Compute a deterministic salted SHA-256 hash formatted for audit records."""
    payload = raw.encode("utf-8", errors="replace") if isinstance(raw, str) else raw
    salted = f"{salt}:".encode("utf-8") + payload
    digest = hashlib.sha256(salted).hexdigest()
    return f"sha256-{digest}"


def secret_shapes_present(text: str) -> list[str]:
    """Return sorted names of secret shapes matched in serialized text."""
    return sorted(name for name, pat in SECRET_PATTERNS.items() if pat.search(text))


def assert_no_raw_secrets(serialized_text: str, context: str = "telemetry") -> None:
    """Fail closed if any unredacted credential pattern appears in serialized output."""
    found = secret_shapes_present(serialized_text)
    if found:
        raise SecretLeakError(
            f"Refusing to emit {context}: raw secret shape(s) detected: {', '.join(found)}"
        )


def redact_text(text: str, salt: str = "ghostwire-v1") -> str:
    """Replace raw secret shapes in text with deterministic hashed placeholders."""
    redacted = text
    for shape, pat in SECRET_PATTERNS.items():
        redacted = pat.sub(
            lambda m, s=shape: f"<REDACTED:{s}:{hash_value(m.group(0), salt=salt)[:23]}>",
            redacted,
        )
    return redacted


def redact_structure(obj: Any, salt: str = "ghostwire-v1") -> Any:
    """Recursively hash sensitive keys/values inside arbitrary JSON-like objects."""
    if isinstance(obj, str):
        return redact_text(obj, salt=salt)
    if isinstance(obj, list):
        return [redact_structure(item, salt=salt) for item in obj]
    if isinstance(obj, dict):
        return {str(k): redact_structure(v, salt=salt) for k, v in obj.items()}
    return obj
