"""Adapter isolation and HMAC-SHA256 privacy boundary for Project STRATA."""

from __future__ import annotations

import hashlib
import hmac
import json
import re
from typing import Any, Iterable

from tools.strata.models import ArtifactRecord

EMAIL_ADDR_RE = re.compile(r"\b([A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,})\b")
RECIPIENT_HEADER_RE = re.compile(r"^(?:To|Cc|Bcc|Delivered-To|X-Original-To)\s*:", re.IGNORECASE)
RECEIVED_HEADER_RE = re.compile(r"^Received\s*:", re.IGNORECASE)
RECEIVED_FOR_RE = re.compile(r"(\bfor\s+<?)([A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,})(>?)", re.IGNORECASE)


class HMACPrivacyTokenizer:
    """Deterministic keyed-HMAC tokenizer scrubbing victim/tenant PII at adapter ingestion."""

    def __init__(self, secret_key: str | bytes = "strata-default-ephemeral-salt") -> None:
        self.key = (
            secret_key.encode("utf-8", errors="replace")
            if isinstance(secret_key, str)
            else secret_key
        )

    def tokenize(self, raw_value: str, namespace: str = "id") -> str:
        """Return a stable keyed-HMAC pseudonym for a sensitive identifier."""
        cleaned = raw_value.strip().lower()
        digest = hmac.new(self.key, cleaned.encode("utf-8"), hashlib.sha256).hexdigest()[:16]
        return f"{namespace}:hmac_{digest}"

    def scrub_mime(self, raw_mime: str) -> str:
        """Tokenize recipient PII in RFC-822 headers while preserving line structure and DOM."""
        if not raw_mime:
            return raw_mime
        lines = raw_mime.splitlines(keepends=True)
        out: list[str] = []
        in_headers = True
        active_mode = ""  # "rcpt" | "received" | ""

        for line in lines:
            if in_headers:
                if line.strip() == "":
                    in_headers = False
                    active_mode = ""
                    out.append(line)
                    continue

                if line[0] not in (" ", "\t"):
                    if RECIPIENT_HEADER_RE.match(line):
                        active_mode = "rcpt"
                    elif RECEIVED_HEADER_RE.match(line):
                        active_mode = "received"
                    else:
                        active_mode = ""

                if active_mode == "rcpt":
                    line = EMAIL_ADDR_RE.sub(
                        lambda m: self.tokenize(m.group(1), "rcpt"),
                        line,
                    )
                elif active_mode == "received":
                    line = RECEIVED_FOR_RE.sub(
                        lambda m: f"{m.group(1)}{self.tokenize(m.group(2), 'rcpt')}{m.group(3)}",
                        line,
                    )
            out.append(line)
        return "".join(out)

    def scrub_identity_event(self, event: dict[str, Any]) -> dict[str, Any]:
        """Return a copy of an Entra/M365 audit event with principal and tenant IDs tokenized."""
        scrubbed = dict(event)
        for field_name, namespace in (
            ("user_principal", "upn"),
            ("user_id", "uid"),
            ("tenant_id", "tid"),
        ):
            val = scrubbed.get(field_name)
            if isinstance(val, str) and val.strip():
                prefix = f"{namespace}:hmac_"
                if not val.startswith(prefix):
                    scrubbed[field_name] = self.tokenize(val, namespace)
        return scrubbed


class FrontlineFlagAdapter:
    """Adapter converting analyst-flagged case payloads into scrubbed ArtifactRecords."""

    def __init__(self, tokenizer: HMACPrivacyTokenizer | None = None) -> None:
        self.tokenizer = tokenizer or HMACPrivacyTokenizer()

    def ingest_flag(self, payload: dict[str, Any]) -> ArtifactRecord:
        """Normalize and privacy-scrub a single analyst flag payload."""
        artifact_id = str(payload.get("artifact_id") or payload.get("case_id") or "FLAG-UNKNOWN")
        timestamp_utc = str(payload.get("timestamp_utc") or "1970-01-01T00:00:00Z")
        lure_theme = str(payload.get("lure_theme") or "unknown")
        kit_version = str(payload.get("kit_version") or "unknown")
        raw_mime = self.tokenizer.scrub_mime(str(payload.get("raw_mime") or ""))
        raw_html_js = str(payload.get("captured_gate_html") or payload.get("raw_html_js") or "")
        raw_events = payload.get("identity_events") or []
        scrubbed_events = [self.tokenizer.scrub_identity_event(e) for e in raw_events]

        modalities = sum(bool(x) for x in (raw_mime.strip(), raw_html_js.strip(), scrubbed_events))
        artifact_type = str(payload.get("artifact_type") or "")
        if not artifact_type:
            if modalities > 1:
                artifact_type = "multi_stage_bundle"
            elif raw_mime.strip():
                artifact_type = "email_mime"
            elif raw_html_js.strip():
                artifact_type = "web_gate_html_js"
            else:
                artifact_type = "identity_event_stream"

        return ArtifactRecord(
            artifact_id=artifact_id,
            artifact_type=artifact_type,
            timestamp_utc=timestamp_utc,
            lure_theme=lure_theme,
            kit_version=kit_version,
            raw_mime=raw_mime,
            raw_html_js=raw_html_js,
            identity_events=scrubbed_events,
        )

    def ingest_jsonl(self, lines: Iterable[str]) -> list[ArtifactRecord]:
        """Parse and scrub a stream of JSONL flag records."""
        records: list[ArtifactRecord] = []
        for raw_line in lines:
            line = raw_line.strip()
            if not line:
                continue
            records.append(self.ingest_flag(json.loads(line)))
        return records


class WarehouseBatchAdapter:
    """Batch adapter normalizing candidate threat windows alongside rolling benign baselines."""

    def __init__(self, tokenizer: HMACPrivacyTokenizer | None = None) -> None:
        self.tokenizer = tokenizer or HMACPrivacyTokenizer()
        self._flag_adapter = FrontlineFlagAdapter(tokenizer=self.tokenizer)

    def ingest_window(
        self,
        candidate_rows: Iterable[dict[str, Any]],
        benign_baseline_rows: Iterable[dict[str, Any]],
    ) -> tuple[list[ArtifactRecord], list[ArtifactRecord]]:
        """Scrub candidate threat artifacts and time-matched benign calibration rows."""
        candidates = [self._flag_adapter.ingest_flag(row) for row in candidate_rows]
        benign = [self._flag_adapter.ingest_flag(row) for row in benign_baseline_rows]
        return candidates, benign
