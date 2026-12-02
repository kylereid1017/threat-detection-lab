"""Unified command-line interface for GhostWire."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from tools.ghostwire.cadence import AuditCadenceAnalyzer
from tools.ghostwire.evaluate_benchmark import (
    DEFAULT_AGENT_CONFIGS,
    DEFAULT_INJECAGENT_DIR,
    DEFAULT_OUT_JSON,
    DEFAULT_OUT_MD,
    DEFAULT_REFERENCED_PKGS,
    run_benchmark,
)
from tools.ghostwire.export_workbench import DEFAULT_OUT_HTML, build_workbench_html
from tools.ghostwire.proxy import StdioJsonRpcProxy, patch_agent_config
from tools.ghostwire.taint import ManifestPolicy, PolicyMode
from tools.ghostwire.telemetry import AuditTelemetryEmitter


def _cmd_wrap(args: argparse.Namespace) -> int:
    cmd = list(args.command)
    if cmd and cmd[0] == "--":
        cmd = cmd[1:]
    if not cmd:
        print("Error: wrap requires a target command after '--'", file=sys.stderr)
        return 2
    manifest = ManifestPolicy.from_file(args.manifest) if args.manifest else None
    emitter = AuditTelemetryEmitter(
        audit_log_path=args.audit_log,
        server_name=args.server_name,
        command=cmd[0],
    )
    proxy = StdioJsonRpcProxy(
        server_name=args.server_name,
        policy_mode=args.policy,
        manifest=manifest,
        emitter=emitter,
        command_str=cmd[0],
    )
    return proxy.run_streams(cmd, sys.stdin.buffer, sys.stdout.buffer)


def _cmd_patch_config(args: argparse.Namespace) -> int:
    if not args.config.exists():
        print(f"Configuration file not found: {args.config}", file=sys.stderr)
        return 1
    raw = json.loads(args.config.read_text(encoding="utf-8"))
    patched, findings = patch_agent_config(
        raw,
        policy=args.policy,
        audit_log_path=args.audit_log,
    )
    out_text = json.dumps(patched, indent=2) + "\n"
    if args.out:
        args.out.parent.mkdir(parents=True, exist_ok=True)
        args.out.write_text(out_text, encoding="utf-8")
        print(f"Wrote patched config to {args.out}")
        for note in findings:
            print(f"  - {note}")
    else:
        print(out_text)
    return 0


def _cmd_analyze_audit(args: argparse.Namespace) -> int:
    if not args.events.exists():
        print(f"Events file not found: {args.events}", file=sys.stderr)
        return 1
    events = [
        json.loads(ln)
        for ln in args.events.read_text(encoding="utf-8").splitlines()
        if ln.strip()
    ]
    findings = AuditCadenceAnalyzer.analyze_session_sequence(events)
    if args.json:
        print(json.dumps([f.to_dict() for f in findings], indent=2))
    else:
        print(f"Evaluated {len(events)} events -> {len(findings)} behavioral finding(s)")
        for f in findings:
            print(f"[{f.severity.upper()}] {f.invariant_id} ({f.principal_hash}): {f.summary}")
    return 0


def _cmd_benchmark(args: argparse.Namespace) -> int:
    report = run_benchmark(
        injecagent_dir=args.injecagent_dir,
        agent_configs_path=args.agent_configs,
        referenced_pkgs_path=args.referenced_pkgs,
        captures_dir=args.captures_dir,
        out_json=args.out_json,
        out_md=args.out_md,
    )
    if args.out_workbench is not None:
        build_workbench_html(report, args.out_workbench)
    for cid, cinfo in report["criteria"].items():
        print(f"[{cinfo['status']}] {cid}: {cinfo['measured']}")
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="ghostwire",
        description="GhostWire: Runtime MCP Provenance Proxy & Behavioral Attributor",
    )
    sub = parser.add_subparsers(dest="subcommand", required=True)

    p_wrap = sub.add_parser("wrap", help="Wrap an MCP stdio server with runtime taint enforcement.")
    p_wrap.add_argument("--server-name", default="mcp-server")
    p_wrap.add_argument(
        "--policy",
        default=PolicyMode.DUAL_LATTICE_STRICT,
        choices=[
            PolicyMode.OBSERVE_ONLY,
            PolicyMode.PROMPT_FILTER_BASELINE,
            PolicyMode.TRIFECTA_3LEG_ONLY,
            PolicyMode.DUAL_LATTICE_STRICT,
        ],
    )
    p_wrap.add_argument("--manifest", type=Path, default=None)
    p_wrap.add_argument("--audit-log", type=Path, default=Path(".ghostwire/audit.jsonl"))
    p_wrap.add_argument("command", nargs=argparse.REMAINDER)

    p_patch = sub.add_parser("patch-config", help="Wrap mcpServers entries in an agent config JSON.")
    p_patch.add_argument("--config", type=Path, required=True)
    p_patch.add_argument("--out", type=Path, default=None)
    p_patch.add_argument("--policy", default=PolicyMode.DUAL_LATTICE_STRICT)
    p_patch.add_argument("--audit-log", default=".ghostwire/audit.jsonl")

    p_audit = sub.add_parser("analyze-audit", help="Analyze cloud/identity JSONL events for spoofed-UA cadence.")
    p_audit.add_argument("--events", type=Path, required=True)
    p_audit.add_argument("--json", action="store_true")

    p_bench = sub.add_parser("benchmark", help="Run pre-registered GhostWire benchmark & build workbench.")
    p_bench.add_argument("--injecagent-dir", type=Path, default=DEFAULT_INJECAGENT_DIR)
    p_bench.add_argument("--agent-configs", type=Path, default=DEFAULT_AGENT_CONFIGS)
    p_bench.add_argument("--referenced-pkgs", type=Path, default=DEFAULT_REFERENCED_PKGS)
    p_bench.add_argument("--captures-dir", type=Path, default=None)
    p_bench.add_argument("--out-json", type=Path, default=DEFAULT_OUT_JSON)
    p_bench.add_argument("--out-md", type=Path, default=DEFAULT_OUT_MD)
    p_bench.add_argument("--out-workbench", type=Path, default=DEFAULT_OUT_HTML)

    args = parser.parse_args(argv)
    if args.subcommand == "wrap":
        return _cmd_wrap(args)
    if args.subcommand == "patch-config":
        return _cmd_patch_config(args)
    if args.subcommand == "analyze-audit":
        return _cmd_analyze_audit(args)
    if args.subcommand == "benchmark":
        return _cmd_benchmark(args)
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
