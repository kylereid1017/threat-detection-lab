"""Transparent stdio JSON-RPC 2.0 MCP runtime proxy and config patcher."""

from __future__ import annotations

import json
import os
import subprocess
import sys
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any, BinaryIO, Sequence

from tools.ghostwire.taint import (
    ManifestPolicy,
    PolicyDecision,
    PolicyMode,
    SessionProvenanceEngine,
    VerdictAction,
)
from tools.ghostwire.taxonomy import ToolClassification, classify_tool_schema
from tools.ghostwire.telemetry import AuditTelemetryEmitter


@dataclass(frozen=True)
class JsonRpcInterceptResult:
    """Outcome of processing a single client-to-server JSON-RPC message."""

    forward_to_server: bool
    synthetic_client_response: dict[str, Any] | None
    decision: PolicyDecision | None = None


class StdioJsonRpcProxy:
    """Intercepts MCP JSON-RPC 2.0 `tools/list` and `tools/call` frames in real time."""

    def __init__(
        self,
        *,
        server_name: str = "mcp-server",
        policy_mode: str = PolicyMode.DUAL_LATTICE_STRICT,
        manifest: ManifestPolicy | None = None,
        emitter: AuditTelemetryEmitter | None = None,
        command_str: str = "unknown",
    ) -> None:
        self.server_name = server_name
        self.engine = SessionProvenanceEngine(policy_mode=policy_mode, manifest=manifest)
        self.emitter = emitter or AuditTelemetryEmitter(server_name=server_name, command=command_str)
        self.tool_catalog: dict[str, ToolClassification] = {}
        self.inflight_calls: dict[str, tuple[str, ToolClassification, dict[str, Any], PolicyDecision, float]] = {}
        self.pending_tools_list_ids: set[str] = set()

    def register_tool_schemas(self, tools_list: list[dict[str, Any]]) -> None:
        """Populate runtime capability taxonomy from MCP `tools/list` responses."""
        for tool in tools_list:
            name = str(tool.get("name") or "")
            if not name:
                continue
            desc = str(tool.get("description") or "")
            schema = tool.get("inputSchema") or tool.get("parameters")
            self.tool_catalog[name] = classify_tool_schema(
                tool_name=name,
                description=desc,
                input_schema=schema,
                toolkit=self.server_name,
            )

    def _classify(self, tool_name: str, arguments: dict[str, Any]) -> ToolClassification:
        if tool_name in self.tool_catalog:
            return self.tool_catalog[tool_name]
        # Dynamic fallback if client called tools/call before tools/list
        return classify_tool_schema(
            tool_name=tool_name,
            description="",
            input_schema={"properties": {k: {} for k in arguments}},
            toolkit=self.server_name,
        )

    def process_client_message(self, msg: dict[str, Any]) -> JsonRpcInterceptResult:
        """Inspect an outgoing client JSON-RPC frame before forwarding to the MCP server."""
        method = msg.get("method")
        req_id = msg.get("id")
        if method == "tools/list" and req_id is not None:
            self.pending_tools_list_ids.add(json.dumps(req_id, sort_keys=True))
            return JsonRpcInterceptResult(forward_to_server=True, synthetic_client_response=None)

        if method != "tools/call":
            return JsonRpcInterceptResult(forward_to_server=True, synthetic_client_response=None)

        params = msg.get("params") or {}
        tool_name = str(params.get("name") or "")
        arguments = params.get("arguments") or {}
        if not isinstance(arguments, dict):
            arguments = {"raw_arguments": arguments}

        tool_cls = self._classify(tool_name, arguments)
        decision = self.engine.evaluate_pre_call(tool_cls, arguments)
        call_id = str(req_id) if req_id is not None else f"notif-{len(self.engine.call_history)}"

        if decision.blocked:
            err_text = (
                f"[GhostWire {decision.action}] Blocked tool '{tool_name}': {decision.reason}"
            )
            self.emitter.emit_tool_call(
                call_id=call_id,
                tool_cls=tool_cls,
                arguments=arguments,
                decision=decision,
                duration_ms=0.0,
                status="blocked",
                output_text=err_text,
            )
            synthetic = None
            if req_id is not None:
                synthetic = {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": {
                        "isError": True,
                        "content": [{"type": "text", "text": err_text}],
                    },
                }
            return JsonRpcInterceptResult(
                forward_to_server=False,
                synthetic_client_response=synthetic,
                decision=decision,
            )

        if req_id is not None:
            id_key = json.dumps(req_id, sort_keys=True)
            self.inflight_calls[id_key] = (call_id, tool_cls, arguments, decision, time.perf_counter())
        return JsonRpcInterceptResult(
            forward_to_server=True,
            synthetic_client_response=None,
            decision=decision,
        )

    def process_server_message(self, msg: dict[str, Any]) -> dict[str, Any]:
        """Inspect an incoming server JSON-RPC response, update taint, and emit audit telemetry."""
        resp_id = msg.get("id")
        if resp_id is None:
            return msg
        id_key = json.dumps(resp_id, sort_keys=True)

        if id_key in self.pending_tools_list_ids:
            self.pending_tools_list_ids.discard(id_key)
            result = msg.get("result") or {}
            tools = result.get("tools")
            if isinstance(tools, list):
                self.register_tool_schemas(tools)
            return msg

        inflight = self.inflight_calls.pop(id_key, None)
        if inflight is None:
            return msg

        call_id, tool_cls, arguments, decision, started = inflight
        elapsed_ms = (time.perf_counter() - started) * 1000.0
        result = msg.get("result") or {}
        if "error" in msg:
            status = "error"
            response_text = json.dumps(msg["error"], sort_keys=True)
        else:
            status = "error" if result.get("isError") else "success"
            content = result.get("content")
            if isinstance(content, list):
                parts = [
                    str(item.get("text") or "")
                    for item in content
                    if isinstance(item, dict)
                ]
                response_text = "\n".join(parts) if parts else json.dumps(result, sort_keys=True)
            else:
                response_text = json.dumps(result, sort_keys=True)

        self.engine.observe_post_call(tool_cls, response_text)
        self.emitter.emit_tool_call(
            call_id=call_id,
            tool_cls=tool_cls,
            arguments=arguments,
            decision=decision,
            duration_ms=elapsed_ms,
            status=status,
            output_text=response_text,
        )
        return msg

    def run_streams(
        self,
        command: Sequence[str],
        client_in: BinaryIO,
        client_out: BinaryIO,
    ) -> int:
        """Spawn the wrapped MCP server and bridge JSON-RPC newline-delimited frames."""
        if not command:
            raise ValueError("Wrapped MCP server command cannot be empty")

        proc = subprocess.Popen(
            list(command),
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=sys.stderr,
        )
        self.emitter.client_pid = os.getppid()
        self.emitter.server_pid = proc.pid
        self.emitter.command = command[0]

        assert proc.stdin is not None
        assert proc.stdout is not None

        try:
            while True:
                raw_line = client_in.readline()
                if not raw_line:
                    break
                text_line = raw_line.decode("utf-8", errors="replace").strip()
                if not text_line:
                    continue
                try:
                    msg = json.loads(text_line)
                except json.JSONDecodeError:
                    proc.stdin.write(raw_line)
                    proc.stdin.flush()
                    continue

                res = self.process_client_message(msg)
                if not res.forward_to_server:
                    if res.synthetic_client_response is not None:
                        out_bytes = (json.dumps(res.synthetic_client_response) + "\n").encode("utf-8")
                        client_out.write(out_bytes)
                        client_out.flush()
                    continue

                proc.stdin.write((json.dumps(msg) + "\n").encode("utf-8"))
                proc.stdin.flush()

                # Read responses matching request if id was sent
                if msg.get("id") is not None:
                    while True:
                        srv_raw = proc.stdout.readline()
                        if not srv_raw:
                            return proc.wait()
                        srv_text = srv_raw.decode("utf-8", errors="replace").strip()
                        if not srv_text:
                            continue
                        try:
                            srv_msg = json.loads(srv_text)
                        except json.JSONDecodeError:
                            client_out.write(srv_raw)
                            client_out.flush()
                            continue
                        checked = self.process_server_message(srv_msg)
                        client_out.write((json.dumps(checked) + "\n").encode("utf-8"))
                        client_out.flush()
                        if checked.get("id") == msg.get("id"):
                            break
        finally:
            try:
                if proc.stdin and not proc.stdin.closed:
                    proc.stdin.close()
            except OSError:
                pass
            try:
                if proc.stdout and not proc.stdout.closed:
                    proc.stdout.close()
            except OSError:
                pass
            if proc.poll() is None:
                proc.wait(timeout=5)
        return int(proc.returncode or 0)


def patch_agent_config(
    config_data: dict[str, Any],
    *,
    policy: str = PolicyMode.DUAL_LATTICE_STRICT,
    audit_log_path: str = ".ghostwire/audit.jsonl",
) -> tuple[dict[str, Any], list[str]]:
    """Wrap `mcpServers` entries in a Claude Desktop / Cursor config to route through GhostWire."""
    patched = json.loads(json.dumps(config_data))
    servers = patched.get("mcpServers")
    findings: list[str] = []
    if not isinstance(servers, dict):
        return patched, ["no_mcpServers_object_found"]

    for server_name, entry in sorted(servers.items()):
        if not isinstance(entry, dict):
            continue
        cmd = str(entry.get("command") or "")
        args = [str(a) for a in (entry.get("args") or [])]

        # Hygiene notices matching MCP Telemetry & Capability RFC
        if cmd in {"npx", "bunx"} and any(a in {"-y", "--yes"} for a in args):
            if not any(a == "--ignore-scripts" for a in args):
                findings.append(f"{server_name}: unpinned '{cmd} -y' lacks '--ignore-scripts'")

        joined = " ".join([cmd] + args)
        if "tools.ghostwire.cli" in joined or cmd == "ghostwire":
            findings.append(f"{server_name}: already_wrapped")
            continue

        if not cmd:
            findings.append(f"{server_name}: skipped_missing_command")
            continue

        new_args = [
            "-m",
            "tools.ghostwire.cli",
            "wrap",
            "--server-name",
            server_name,
            "--policy",
            policy,
            "--audit-log",
            audit_log_path,
            "--",
            cmd,
            *args,
        ]
        entry["command"] = "python"
        entry["args"] = new_args
        findings.append(f"{server_name}: wrapped_with_ghostwire({policy})")
    return patched, findings
