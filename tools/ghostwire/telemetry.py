"""RFC-compliant mcp.tool_call v1.0 and OpenTelemetry GenAI telemetry emitter."""

from __future__ import annotations

import json
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from tools.ghostwire.secrets_guard import assert_no_raw_secrets, hash_value
from tools.ghostwire.taint import PolicyDecision
from tools.ghostwire.taxonomy import ToolClassification


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"


class AuditTelemetryEmitter:
    """Emits privacy-preserving, secret-guarded `mcp.tool_call` and OTel GenAI records."""

    def __init__(
        self,
        audit_log_path: Path | None = None,
        *,
        session_id: str | None = None,
        agent_runtime: str = "ghostwire-mcp-proxy",
        agent_version: str = "0.1.0",
        client_pid: int = 0,
        server_name: str = "default",
        server_pid: int = 0,
        package_identity: str = "unknown",
        command: str = "unknown",
        salt: str = "ghostwire-v1",
    ) -> None:
        self.audit_log_path = audit_log_path
        self.session_id = session_id or f"sess-{uuid.uuid4().hex[:12]}"
        self.agent_runtime = agent_runtime
        self.agent_version = agent_version
        self.client_pid = client_pid
        self.server_name = server_name
        self.server_pid = server_pid
        self.package_identity = package_identity
        self.command = command
        self.salt = salt
        self.records: list[dict[str, Any]] = []

    def emit_tool_call(
        self,
        *,
        call_id: str,
        tool_cls: ToolClassification,
        arguments: dict[str, Any],
        decision: PolicyDecision,
        duration_ms: float,
        status: str,
        output_text: str,
        timestamp_utc: str | None = None,
    ) -> dict[str, Any]:
        """Build, validate against raw secret leakage, record, and optionally persist a tool-call event."""
        ts = timestamp_utc or _utc_now_iso()
        arg_hashes = {
            str(k): hash_value(
                v if isinstance(v, str) else json.dumps(v, sort_keys=True, default=str),
                salt=self.salt,
            )
            for k, v in sorted((arguments or {}).items())
        }
        out_bytes = output_text.encode("utf-8", errors="replace")
        record: dict[str, Any] = {
            "spec_version": "1.0",
            "event_type": "mcp.tool_call",
            "timestamp": ts,
            "session": {
                "session_id": self.session_id,
                "agent_runtime": self.agent_runtime,
                "agent_version": self.agent_version,
                "client_pid": self.client_pid,
            },
            "server": {
                "server_name": self.server_name,
                "transport": "stdio",
                "server_pid": self.server_pid,
                "package_identity": self.package_identity,
                "command": self.command,
            },
            "invocation": {
                "call_id": call_id,
                "tool_name": tool_cls.tool_name,
                "tool_key": tool_cls.tool_key,
                "argument_hashes": arg_hashes,
                "duration_ms": round(float(duration_ms), 3),
                "status": status,
                "output_bytes": len(out_bytes),
                "output_hash": hash_value(out_bytes, salt=self.salt),
            },
            "provenance": {
                "capabilities": list(decision.capabilities),
                "session_tainted": decision.tainted,
                "private_reads_count": decision.private_reads_count,
                "verdict": decision.action,
                "blocked": decision.blocked,
                "matched_encoding": decision.matched_encoding,
                "reason": decision.reason,
            },
            "otel_attributes": {
                "gen_ai.operation.name": "execute_tool",
                "gen_ai.tool.name": tool_cls.tool_name,
                "gen_ai.tool.call.id": call_id,
                "mcp.server.name": self.server_name,
                "mcp.session.tainted": decision.tainted,
                "mcp.provenance.verdict": decision.action,
                "mcp.provenance.blocked": decision.blocked,
            },
        }
        serialized = json.dumps(record, sort_keys=True)
        assert_no_raw_secrets(serialized, context="mcp.tool_call")
        self.records.append(record)
        if self.audit_log_path is not None:
            self.audit_log_path.parent.mkdir(parents=True, exist_ok=True)
            with self.audit_log_path.open("a", encoding="utf-8") as fh:
                fh.write(serialized + "\n")
        return record
