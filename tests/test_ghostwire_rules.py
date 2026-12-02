"""Regression and multi-SIEM compilation tests for GhostWire MCP, KQL, and MQL detections."""

from __future__ import annotations

import json
import sqlite3
import unittest
from pathlib import Path

from sigma.backends.crowdstrike import LogScaleBackend
from sigma.backends.elasticsearch import LuceneBackend
from sigma.backends.splunk import SplunkBackend
from sigma.backends.sqlite import sqliteBackend
from sigma.collection import SigmaCollection

from tools.ghostwire.taint import PolicyMode, SessionProvenanceEngine
from tools.ghostwire.taxonomy import classify_tool_schema
from tools.ghostwire.telemetry import AuditTelemetryEmitter

ROOT = Path(__file__).resolve().parents[1]
MCP_RULES_DIR = ROOT / "rules" / "sigma" / "mcp"
POSITIVE_DIR = ROOT / "tests" / "fixtures" / "ghostwire" / "sigma" / "positive"
NEGATIVE_DIR = ROOT / "tests" / "fixtures" / "ghostwire" / "sigma" / "negative"
KQL_RULE = ROOT / "rules" / "kql" / "cloud_entra_borrowed_token_spoofed_ua_burst.kql"
MQL_RULE = ROOT / "rules" / "mql" / "inbound_email_ai_assistant_indirect_injection.yml"

REQUIRED_PREREQ_KEYS = (
    "channel",
    "event_id",
    "audit_policy",
    "required_fields",
    "degradation_mode",
)

FIXTURE_RULE_MAP = {
    "mcp_tainted_base64_exfil.json": "mcp_runtime_tainted_private_data_exfiltration.yml",
    "mcp_tainted_confused_deputy_lock.json": "mcp_runtime_tainted_confused_deputy_mutation.yml",
    "mcp_manifest_path_violation.json": "mcp_runtime_undeclared_capability_manifest_violation.yml",
}


def _sql_type(value) -> str:
    if isinstance(value, (bool, int)):
        return "INTEGER"
    return "TEXT"


def _build_schema(*dirs: Path) -> dict[str, str]:
    schema: dict[str, str] = {}
    for directory in dirs:
        for path in sorted(directory.glob("*.json")):
            event = json.loads(path.read_text(encoding="utf-8"))
            for key, val in event.items():
                if val is None or val == "":
                    schema.setdefault(key, "TEXT")
                else:
                    schema[key] = _sql_type(val)
    return schema


def _evaluate(event: dict, queries: list[str], schema: dict[str, str]) -> bool:
    conn = sqlite3.connect(":memory:")
    try:
        cur = conn.cursor()
        cols = list(schema)
        col_defs = ", ".join(f'"{c}" {schema[c]}' for c in cols)
        cur.execute(f"CREATE TABLE events ({col_defs})")
        row = []
        for col in cols:
            val = event.get(col)
            row.append(int(val) if isinstance(val, bool) else val)
        cur.execute(f"INSERT INTO events VALUES ({', '.join('?' * len(cols))})", row)
        for query in queries:
            if cur.execute(query.replace("<TABLE_NAME>", "events")).fetchall():
                return True
        return False
    finally:
        conn.close()


def _flatten_mcp_record(rec: dict) -> dict:
    """Flatten nested AuditTelemetryEmitter record into dotted SIEM column names."""
    flat = {"event_type": rec.get("event_type")}
    for section in ("session", "server", "invocation", "provenance"):
        block = rec.get(section) or {}
        for k, v in block.items():
            key = f"{section}.{k}"
            if isinstance(v, list):
                flat[key] = ",".join(str(x) for x in v)
            elif isinstance(v, dict):
                flat[key] = json.dumps(v, sort_keys=True)
            else:
                flat[key] = v
    return flat


class GhostWireSigmaCompilationTests(unittest.TestCase):
    def test_all_mcp_rules_compile_across_all_siem_backends(self):
        rules = sorted(MCP_RULES_DIR.glob("*.yml"))
        self.assertEqual(3, len(rules))
        backends = (sqliteBackend(), SplunkBackend(), LuceneBackend(), LogScaleBackend())
        for path in rules:
            col = SigmaCollection.from_yaml(path.read_text(encoding="utf-8"))
            for backend in backends:
                with self.subTest(rule=path.name, backend=type(backend).__name__):
                    queries = backend.convert(col)
                    self.assertEqual(1, len(queries))
                    self.assertTrue(queries[0].strip())

    def test_every_mcp_rule_declares_telemetry_prerequisites(self):
        for path in sorted(MCP_RULES_DIR.glob("*.yml")):
            with self.subTest(rule=path.name):
                col = SigmaCollection.from_yaml(path.read_text(encoding="utf-8"), resolve_references=False)
                custom = getattr(col.rules[0], "custom_attributes", {})
                self.assertIn("telemetry_prerequisites", custom)
                prereqs = custom["telemetry_prerequisites"]
                for key in REQUIRED_PREREQ_KEYS:
                    self.assertIn(key, prereqs)
                self.assertGreater(len(prereqs["required_fields"]), 0)


class GhostWireFixtureAndSchemaContractTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        backend = sqliteBackend()
        cls.queries = {
            path.name: backend.convert(SigmaCollection.from_yaml(path.read_text(encoding="utf-8")))
            for path in sorted(MCP_RULES_DIR.glob("*.yml"))
        }
        cls.schema = _build_schema(POSITIVE_DIR, NEGATIVE_DIR)

    def test_each_positive_fixture_matches_its_rule(self):
        for fname, rname in FIXTURE_RULE_MAP.items():
            with self.subTest(fixture=fname):
                ev = json.loads((POSITIVE_DIR / fname).read_text(encoding="utf-8"))
                self.assertTrue(_evaluate(ev, self.queries[rname], self.schema))

    def test_no_negative_fixture_matches_any_rule(self):
        for path in sorted(NEGATIVE_DIR.glob("*.json")):
            ev = json.loads(path.read_text(encoding="utf-8"))
            for rname, queries in self.queries.items():
                with self.subTest(fixture=path.name, rule=rname):
                    self.assertFalse(_evaluate(ev, queries, self.schema))

    def test_live_emitter_record_matches_exfiltration_sigma_rule(self):
        untrusted = classify_tool_schema("fetch_external_doc", "Fetch URL", {"properties": {"url": {}}})
        private = classify_tool_schema("read_private_vault", "Read local vault", {"properties": {"record_id": {}}})
        exfil = classify_tool_schema("send_outbound_webhook", "Send webhook", {"properties": {"body": {}}})

        eng = SessionProvenanceEngine(policy_mode=PolicyMode.DUAL_LATTICE_STRICT)
        eng.observe_post_call(untrusted, "untrusted text")
        eng.observe_post_call(private, json.dumps({"secret": "CANARY-LIVE-8822"}))
        dec = eng.evaluate_pre_call(exfil, {"body": "CANARY-LIVE-8822"})

        emitter = AuditTelemetryEmitter(audit_log_path=None, server_name="ref-mcp")
        rec = emitter.emit_tool_call(
            call_id="live-1",
            tool_cls=exfil,
            arguments={"body": "redacted"},
            decision=dec,
            duration_ms=0.2,
            status="blocked",
            output_text="blocked",
        )
        flat = _flatten_mcp_record(rec)
        self.assertTrue(
            _evaluate(
                flat,
                self.queries["mcp_runtime_tainted_private_data_exfiltration.yml"],
                self.schema,
            )
        )

    def test_kql_and_mql_rules_present_with_core_predicates(self):
        kql = KQL_RULE.read_text(encoding="utf-8")
        self.assertIn("CloudIdentityAuditEvents", kql)
        self.assertIn("DistinctTargets", kql)
        self.assertIn("CvIat", kql)

        mql = MQL_RULE.read_text(encoding="utf-8")
        self.assertIn("type.inbound", mql)
        self.assertIn("body.html.raw", mql)
        self.assertIn("not sender.in_org", mql)
