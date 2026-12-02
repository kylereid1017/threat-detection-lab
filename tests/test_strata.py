"""Unit and integration tests for Project STRATA (tools/strata)."""

from __future__ import annotations

import base64
import json
import re
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import yaml
import yara

from tools.strata import (
    TIER_1_CONFIRMED_PHAAS_CAMPAIGN,
    TIER_2_HIGH_CONFIDENCE_KIT_CLUSTER,
    TIER_3_STRUCTURAL_ANOMALY_HOLD,
    TIER_4_BENIGN_SUPPRESSED,
    ArtifactRecord,
    BipartiteInvariantGraph,
    CounterfactualRobustness,
    DispositionEngine,
    EvidenceRecord,
    FrontlineFlagAdapter,
    GateLensExtractor,
    GhostTraceExtractor,
    HMACPrivacyTokenizer,
    InvariantPluginRegistry,
    LureDNAExtractor,
    ProposedJSInvariant,
    SecretLeakError,
    WarehouseBatchAdapter,
    assert_no_raw_secrets,
    build_workbench_html,
    compute_family_entropy,
    deobfuscate_string_array_js,
    hash_secret,
    iter_mbox_messages,
    redact_secrets_in_excerpt,
    verify_ai_proposals,
    wilson_upper_bound,
)
from tools.strata.cli import main as strata_cli_main
import tools.strata.eval_gates as strata_eval_gates
from tools.strata.eval_gates import UNICODE_QR_SAMPLE, run_all_validation_gates


def _b64(text: str) -> str:
    return base64.b64encode(text.encode("utf-8")).decode("ascii")


class ModelsAndSecretGuardTests(unittest.TestCase):
    def test_evidence_record_requires_non_empty_locator_and_deterministic_id(self):
        with self.assertRaises(ValueError):
            EvidenceRecord.build(
                artifact_id="A1",
                module="luredna",
                stage="stage_1_delivery",
                invariant_id="INV_TEST",
                invariant_family="mime_transport",
                value_norm="x",
                raw_locator="   ",
                verbatim_excerpt="sample",
            )
        r1 = EvidenceRecord.build(
            artifact_id="A1",
            module="luredna",
            stage="stage_1_delivery",
            invariant_id="INV_TEST",
            invariant_family="mime_transport",
            value_norm="val",
            raw_locator="mime:L1-L2",
            verbatim_excerpt="excerpt",
        )
        r2 = EvidenceRecord.build(
            artifact_id="A1",
            module="luredna",
            stage="stage_1_delivery",
            invariant_id="INV_TEST",
            invariant_family="mime_transport",
            value_norm="val",
            raw_locator="mime:L1-L2",
            verbatim_excerpt="excerpt",
        )
        self.assertEqual(r1.record_id, r2.record_id)

    def test_secret_leak_guard_blocks_raw_tokens_and_jwts(self):
        raw_tg = "https://api.telegram.org/bot123456789:AAFakeSecretBotValue9876543210/sendMessage"
        raw_jwt = "eyJhbGciOiJIUzI1NiJ9.eyJyb2xlIjoiY3Jvd24ifQ.FakeSignaturePart12345"
        with self.assertRaises(SecretLeakError):
            assert_no_raw_secrets(raw_tg, context="unit_test")
        with self.assertRaises(SecretLeakError):
            assert_no_raw_secrets(raw_jwt, context="unit_test")

        redacted = redact_secrets_in_excerpt(f"tg={raw_tg} jwt={raw_jwt}")
        self.assertIn("<REDACTED:telegram_bot_token:sha256:", redacted)
        self.assertIn("<REDACTED:jwt:sha256:", redacted)
        assert_no_raw_secrets(redacted, context="redacted_check")

        rec = EvidenceRecord.build(
            artifact_id="A1",
            module="gatelens",
            stage="stage_3_harvester_sink",
            invariant_id="INV_SINK_EXFIL_ENDPOINT",
            invariant_family="exfil_sink",
            value_norm=f"telegram_bot:{hash_secret('123456789:AAFakeSecretBotValue9876543210')}",
            raw_locator="js:byte_10..40",
            verbatim_excerpt=raw_tg,
        )
        serialized = rec.to_json()
        self.assertNotIn("AAFakeSecretBotValue", serialized)


class LureDNAExtractorTests(unittest.TestCase):
    def setUp(self):
        self.ext = LureDNAExtractor()

    def test_mime_boundary_contradiction_and_line_locators(self):
        raw_mime = (
            "From: Sender <sender@example.invalid>\n"
            "To: Target <victim@example.invalid>\n"
            "Subject: Shared Doc\n"
            "X-Mailer: Apple Mail (2.3774.200.91)\n"
            'Content-Type: multipart/alternative; boundary="===============1234567890123456789=="\n\n'
            "--===============1234567890123456789==\n"
            "Content-Type: text/plain\n\nHello\n"
        )
        art = ArtifactRecord(
            artifact_id="M1",
            artifact_type="email_mime",
            timestamp_utc="2026-10-01T00:00:00Z",
            raw_mime=raw_mime,
        )
        recs = self.ext.extract(art)
        by_id = {r.invariant_id: r for r in recs}
        self.assertEqual(by_id["INV_MIME_BOUNDARY_GRAMMAR"].value_norm, "python_email_mime_19digit")
        self.assertEqual(by_id["INV_MIME_BOUNDARY_GRAMMAR"].raw_locator, "mime:L5-L5")
        self.assertEqual(
            by_id["INV_MIME_BOUNDARY_MAILER_CONTRADICTION"].value_norm,
            "python_email_mime_19digit_vs_apple_mail",
        )
        self.assertEqual(by_id["INV_MIME_BOUNDARY_MAILER_CONTRADICTION"].raw_locator, "mime:L4-L5")

    def test_dom_skeleton_simhash_invariant_across_prose_swaps(self):
        def _make_eml(headline: str, url: str, junk_salt: str) -> str:
            junk = "".join(
                f'<span class="jk-slot-{i}" data-junk="{i}" data-rnd="{junk_salt}-{i}" style="display:none"></span>'
                for i in range(1, 7)
            )
            html = f"<html><body><div><table><tr><td><p>{headline}</p><a href='{url}'>Click</a></td></tr></table>{junk}</div></body></html>"
            return f"Subject: {headline}\nContent-Type: text/html; charset=utf-8\n\n{html}"

        a1 = ArtifactRecord("D1", "email_mime", "2026-10-01T00:00:00Z", raw_mime=_make_eml("SharePoint Review", "https://a.invalid/1", "s1"))
        a2 = ArtifactRecord("D2", "email_mime", "2026-10-02T00:00:00Z", raw_mime=_make_eml("DHL Parcel Alert", "https://b.invalid/2", "s2"))
        r1 = {r.invariant_id: r.value_norm for r in self.ext.extract(a1)}
        r2 = {r.invariant_id: r.value_norm for r in self.ext.extract(a2)}
        self.assertEqual(r1["INV_DOM_TAG_PAIR_SKELETON"], r2["INV_DOM_TAG_PAIR_SKELETON"])
        self.assertEqual(r1["INV_DOM_FIXED_JUNK_ATTR_SEQUENCE"], r2["INV_DOM_FIXED_JUNK_ATTR_SEQUENCE"])

    def test_reply_padding_negative_when_in_reply_to_present(self):
        body = "\n".join(
            f"<div><p>From: a{i}@x.invalid<br>Sent: Mon<br>To: b@y.invalid<br>Subject: Re: {i}</p></div>"
            for i in range(4)
        )
        no_ref = ArtifactRecord(
            "P1",
            "email_mime",
            "2026-10-01T00:00:00Z",
            raw_mime=f"Subject: Re: Test\nContent-Type: text/html\n\n<html><body>{body}</body></html>",
        )
        with_ref = ArtifactRecord(
            "P2",
            "email_mime",
            "2026-10-01T00:00:00Z",
            raw_mime=f"Subject: Re: Test\nIn-Reply-To: <msg-1@x.invalid>\nContent-Type: text/html\n\n<html><body>{body}</body></html>",
        )
        self.assertTrue(any(r.invariant_id == "INV_THREAD_FABRICATED_REPLY_PADDING" for r in self.ext.extract(no_ref)))
        self.assertFalse(any(r.invariant_id == "INV_THREAD_FABRICATED_REPLY_PADDING" for r in self.ext.extract(with_ref)))

    def test_structural_qrs_and_double_base64_fragment_no_pii_leak(self):
        target_email = "secret-exec@victim-corp.invalid"
        dbl = _b64(_b64(target_email))
        cells = "".join(
            f'<td style="background:{"#000" if i % 2 == 0 else "#fff"}">&nbsp;</td>' for i in range(30)
        )
        html = (
            f"<html><body>"
            f'<pre style="font-family: \'Courier New\', monospace; font-size: 9px;">{UNICODE_QR_SAMPLE}</pre>'
            f"<table><tr>{cells}</tr></table>"
            f'<a href="https://gate.invalid/open#{dbl}">Link</a>'
            f'<a href="https://gate.invalid/v#SandBox">Gate</a>'
            f"</body></html>"
        )
        art = ArtifactRecord(
            "Q1",
            "email_mime",
            "2026-10-01T00:00:00Z",
            raw_mime=f"Subject: QR\nContent-Type: text/html; charset=utf-8\n\n{html}",
        )
        recs = self.ext.extract(art)
        vals = {(r.invariant_id, r.value_norm): r for r in recs}
        self.assertIn(("INV_QR_UNICODE_PRE_MATRIX", "unicode_pre_qr:courier_new_9px"), vals)
        self.assertIn(("INV_QR_HTML_TABLE_MATRIX", "html_table_pixel_qr"), vals)
        self.assertIn(("INV_URL_FRAGMENT_ENCODING_CHAIN", "fragment_double_base64_target_email"), vals)
        self.assertIn(("INV_GATE_FRAGMENT_ACTIVATION_KEY", "activation_hash:#SandBox"), vals)
        joined = " ".join(r.to_json() for r in recs)
        self.assertNotIn(target_email, joined)


class GateLensExtractorTests(unittest.TestCase):
    def setUp(self):
        self.ext = GateLensExtractor()

    def test_static_unpack_atob_fromcharcode_and_xor(self):
        inner_b64 = _b64('if (location.hash === "#SandBox") { const platform_id = 780590; }')
        char_payload = 'fetch("https://ipapi.is/json/");'
        char_codes = ",".join(str(ord(c)) for c in char_payload)
        xor_src = "class PageValidator {} // bot_filter_v2.4.0"
        xor_hex = bytes(ord(c) ^ 0x55 for c in xor_src).hex()
        html_js = (
            f"<script>\n"
            f"eval(atob('{inner_b64}'));\n"
            f"eval(String.fromCharCode({char_codes}));\n"
            f"xor_decode('{xor_hex}', 0x55);\n"
            f"</script>"
        )
        art = ArtifactRecord("G1", "web_gate_html_js", "2026-10-01T00:00:00Z", raw_html_js=html_js)
        recs = self.ext.extract(art)
        vals = {(r.invariant_id, r.value_norm): r for r in recs}
        self.assertIn(("INV_GATE_FRAGMENT_ACTIVATION_KEY", "activation_hash:#SandBox"), vals)
        self.assertIn(("INV_GATE_PLATFORM_MAGIC_CONSTANT", "platform_constant:780590"), vals)
        self.assertIn(("INV_GATE_ASN_GEO_LOOKUP", "asn_lookup:ipapi.is"), vals)
        self.assertIn(("INV_GATE_PAGEVALIDATOR_BEHAVIOR_CLASS", "page_validator_behavioral_telemetry"), vals)
        self.assertIn(("INV_GATE_PLATFORM_MAGIC_CONSTANT", "bot_filter_v2_4_0"), vals)
        for rec in recs:
            self.assertTrue(rec.raw_locator.startswith("js:byte_"))

    def test_webcrypto_auth_flows_and_hashed_sinks(self):
        tg_tok = "554433221:AAFakeGateLensSecretTokenValueXYZ123"
        html_js = f"""
        <style>.hp-trap {{ display:none; }}</style>
        <script>
        const dec = crypto.subtle.decrypt({{name: "AES-GCM"}}, k, buf); // workers.dev/key/rotate
        if (e.isTrusted) crypto.subtle.sign("HMAC", k, d); // sha-256 proof_of_work startsWith("000")
        const flow = ["/oauth2/v2.0/devicecode", "ESTSAUTH"];
        const tg = "https://api.telegram.org/bot{tg_tok}/sendMessage";
        const app = Vue.createApp({{name: "MailVault"}});
        const jwt = {{"crown": true}};
        fetch("/refresh_token_valid");
        </script>
        """
        art = ArtifactRecord("G2", "web_gate_html_js", "2026-10-01T00:00:00Z", raw_html_js=html_js)
        recs = self.ext.extract(art)
        vals = {(r.invariant_id, r.value_norm) for r in recs}
        self.assertIn(("INV_GATE_CSS_HONEYPOT_TRAP", "css_hp_trap"), vals)
        self.assertIn(("INV_GATE_ISTRUSTED_HMAC_POW", "istrusted_hmac_pow"), vals)
        self.assertIn(("INV_GATE_WEBCRYPTO_AES_GCM_WORKER", "webcrypto_aes_gcm_rotating_worker"), vals)
        self.assertIn(("INV_AUTH_FLOW_MODE", "dual_mode_aitm_and_device_code"), vals)
        self.assertIn(("INV_SINK_EXFIL_ENDPOINT", f"telegram_bot:{hash_secret(tg_tok)}"), vals)
        self.assertIn(("INV_PANEL_ARCHITECTURE_SIGNATURE", "mailvault_vue_outlook_clone"), vals)
        self.assertIn(("INV_PANEL_ARCHITECTURE_SIGNATURE", "jwt_crown_admin_flag"), vals)
        self.assertIn(("INV_PANEL_ARCHITECTURE_SIGNATURE", "refresh_token_valid_polling"), vals)
        for rec in recs:
            self.assertNotIn(tg_tok, rec.to_json())


class GhostTraceExtractorTests(unittest.TestCase):
    def setUp(self):
        self.ext = GhostTraceExtractor()

    def test_post_auth_automation_signals(self):
        events = [
            {
                "event_id": "e1",
                "timestamp_utc": "2026-04-01T08:00:00Z",
                "operation": "UserLoggedIn",
                "user_principal": "victim@org.invalid",
                "user_id": "uid-1",
                "asn_type": "residential",
                "client_user_agent": "Mozilla/5.0 Chrome/134.0",
            },
            {
                "event_id": "e2",
                "timestamp_utc": "2026-04-01T09:00:00Z",
                "operation": "SoftwareTokenActivated",
                "user_principal": "victim@org.invalid",
                "user_id": "uid-1",
                "device_name": "NO_DEVICE",
                "asn_type": "paas",
                "source_asn_org": "Railway Corporation",
                "client_user_agent": "BAV2ROPC/1.0",
                "grant_type": "refresh_token",
                "client_app": "BAV2ROPC",
            },
            {
                "event_id": "e3",
                "timestamp_utc": "2026-04-01T21:00:00Z",
                "operation": "UserLoggedIn",
                "user_principal": "victim@org.invalid",
                "user_id": "uid-1",
                "asn_type": "paas",
                "source_asn_org": "Railway Corporation",
                "client_user_agent": "BAV2ROPC/1.0",
                "grant_type": "refresh_token",
                "client_app": "BAV2ROPC",
            },
            {
                "event_id": "e4",
                "timestamp_utc": "2026-04-01T21:01:00Z",
                "operation": "SearchQueryInitiated",
                "user_principal": "victim@org.invalid",
                "user_id": "uid-1",
                "items_accessed": 55,
                "latency_ms": 380,
                "query_text": "wire invoice bank",
            },
        ]
        art = ArtifactRecord("T1", "identity_event_stream", "2026-04-01T21:05:00Z", identity_events=events)
        recs = self.ext.extract(art)
        vals = {(r.invariant_id, r.value_norm) for r in recs}
        self.assertIn(("INV_POSTAUTH_BORROWED_TOKEN_IDENTITY_COLLAPSE", "identity_collapse:paas:bav2ropc"), vals)
        self.assertIn(("INV_POSTAUTH_PAAS_BAV2ROPC_CADENCE", "paas_refresh_cadence:BAV2ROPC:railway:twice_daily_12h"), vals)
        self.assertIn(("INV_POSTAUTH_SILENT_NO_DEVICE_MFA", "silent_no_device_mfa_with_dormancy"), vals)
        self.assertIn(("INV_POSTAUTH_LLM_INBOX_SWEEP", "machine_speed_llm_inbox_sweep"), vals)
        self.assertNotIn("victim@org.invalid", " ".join(r.to_json() for r in recs))


class BipartiteGraphAndGatesTests(unittest.TestCase):
    def test_supernode_suppression_and_single_family_blocking(self):
        graph = BipartiteInvariantGraph()
        benign_evs = [
            EvidenceRecord.build(
                artifact_id=f"BEN-{i}",
                module="luredna",
                stage="stage_1_delivery",
                invariant_id="INV_MIME_BOUNDARY_GRAMMAR",
                invariant_family="mime_transport",
                value_norm="generic_boundary",
                raw_locator="mime:L1-L1",
                verbatim_excerpt="generic",
            )
            for i in range(40)
        ]
        graph.calibrate_benign_prevalence(benign_evs, total_benign_artifacts=100, max_prevalence=0.02, max_fanout=25)
        self.assertIn(("INV_MIME_BOUNDARY_GRAMMAR", "generic_boundary"), graph.suppressed_invariants)

        # Two benign-like artifacts sharing generic_boundary + single rare family should NOT cluster
        for aid in ("X1", "X2"):
            a = ArtifactRecord(aid, "email_mime", "2026-10-01T00:00:00Z")
            recs = [
                EvidenceRecord.build(
                    artifact_id=aid,
                    module="luredna",
                    stage="stage_1_delivery",
                    invariant_id="INV_MIME_BOUNDARY_GRAMMAR",
                    invariant_family="mime_transport",
                    value_norm="generic_boundary",
                    raw_locator="mime:L1-L1",
                    verbatim_excerpt="generic",
                ),
                EvidenceRecord.build(
                    artifact_id=aid,
                    module="luredna",
                    stage="stage_1_delivery",
                    invariant_id="INV_DOM_TAG_PAIR_SKELETON",
                    invariant_family="dom_skeleton",
                    value_norm="simhash64:1111222233334444",
                    raw_locator="dom:/html/body",
                    verbatim_excerpt="div>table",
                ),
            ]
            graph.ingest(a, recs)
        self.assertEqual([], graph.build_clusters())

    def test_all_nine_validation_gates_pass_and_rules_compile(self):
        report = run_all_validation_gates()
        self.assertTrue(report["all_gates_passed"], msg=json.dumps(report["gates"], indent=2))
        g1 = report["gates"]["gate_1_historical_anchor_backtest"]
        self.assertEqual(g1["pure_clusters"], 3)
        self.assertEqual(g1["tier1_confirmed_clusters"], 3)

        g3 = report["gates"]["gate_3_real_benign_contrast_set"]
        self.assertEqual(g3["false_positive_clusters"], 0)
        benign_bd = g3["benign_tier_breakdown"]
        self.assertEqual(benign_bd.get(TIER_1_CONFIRMED_PHAAS_CAMPAIGN, 0), 0)
        self.assertEqual(benign_bd.get(TIER_2_HIGH_CONFIDENCE_KIT_CLUSTER, 0), 0)

        wild_gate = report["gates"]["gate_5_wild_corpus_discovery"]
        self.assertTrue(wild_gate["passed"])
        self.assertGreaterEqual(wild_gate["wild_clusters_discovered"], 3)
        self.assertGreaterEqual(wild_gate["modern_clusters_discovered"], 1)
        self.assertGreaterEqual(wild_gate["modern_spf_dkim_pass_count"], 1)
        bridge = wild_gate["cross_stage_bridge"]
        self.assertGreaterEqual(bridge["qp_unfolded_fragment_url_emails"], bridge["raw_fragment_url_emails"])

        g6 = report["gates"]["gate_6_urlscan_web_bundle_clustering"]
        self.assertTrue(g6["passed"])
        self.assertGreaterEqual(g6["multi_host_kit_clusters"], 1)
        self.assertGreaterEqual(g6["suppressed_runtime_supernodes"], 1)

        g7 = report["gates"]["gate_7_multi_platform_cloud_captures"]
        self.assertTrue(g7["passed"])
        self.assertEqual(g7["platforms_verified"], 4)

        g8 = report["gates"]["gate_8_modern_2024_2025_benign_contrast"]
        self.assertTrue(g8["passed"])
        self.assertEqual(g8["false_positive_clusters"], 0)
        self.assertEqual(g8["false_positive_interdicts"], 0)

        g9 = report["gates"]["gate_9_adversarial_evasion_stress_test"]
        self.assertTrue(g9["passed"])
        self.assertEqual(g9["max_empirical_vs_analytic_error"], 0)
        self.assertTrue(g9["raw_venom_boundary_dom_mutation_linked"])

        for clu in report["clusters"]:
            self.assertEqual(clu["disposition"]["tier"], TIER_1_CONFIRMED_PHAAS_CAMPAIGN)
            compiled = yara.compile(source=clu["draft_yara_rule"])
            self.assertIsNotNone(compiled)
            parsed_sigma = yaml.safe_load(clu["draft_sigma_rule"])
            self.assertEqual(parsed_sigma["detection"]["condition"], "selection")

        for wclu in wild_gate["top_wild_clusters"]:
            compiled = yara.compile(source=wclu["draft_yara_rule"])
            self.assertIsNotNone(compiled)

        for mclu in wild_gate["top_modern_clusters"]:
            compiled = yara.compile(source=mclu["draft_yara_rule"])
            self.assertIsNotNone(compiled)

    def test_cli_run_gates_build_workbench_export_and_inspect(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)
            out_json = tmp / "strata_report.json"
            wb_html = tmp / "strata_workbench.html"
            rc = strata_cli_main(
                [
                    "--run-gates",
                    "--export-json",
                    str(out_json),
                    "--build-workbench",
                    "--workbench-out",
                    str(wb_html),
                ]
            )
            self.assertEqual(rc, 0)
            data = json.loads(out_json.read_text(encoding="utf-8"))
            self.assertTrue(data["all_gates_passed"])

            html = wb_html.read_text(encoding="utf-8")
            self.assertIn('<script id="strata-live-report" type="application/json">', html)
            self.assertIn("ALL 9 GATES PASSED", html)
            self.assertIn("STRATA-CLU-001", html)
            self.assertEqual(
                len(re.findall(r"<(?:script[^>]+?src|link[^>]+?href)\s*=\s*[\"']https?://", html, re.I)),
                0,
            )

            eml_path = tmp / "sample.eml"
            eml_path.write_text(
                'X-Mailer: Apple Mail\nContent-Type: multipart/mixed; boundary="===============1234567890123456789=="\n\nHi\n',
                encoding="utf-8",
            )
            inspected_json = tmp / "inspected.json"
            rc2 = strata_cli_main(["--inspect-eml", str(eml_path), "--export-json", str(inspected_json)])
            self.assertEqual(rc2, 0)
            recs = json.loads(inspected_json.read_text(encoding="utf-8"))
            self.assertTrue(any(r["invariant_id"] == "INV_MIME_BOUNDARY_MAILER_CONTRADICTION" for r in recs))

    def test_clean_ci_fallback_mode_passes_all_nine_gates(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            missing = Path(tmpdir) / "nonexistent_corpus"
            with mock.patch.multiple(
                strata_eval_gates,
                EASY_HAM_TAR=missing,
                HARD_HAM_TAR=missing,
                SPAM_1_TAR=missing,
                SPAM_2_TAR=missing,
                MODERN_2024_MBOX=missing,
                MODERN_2025_MBOX=missing,
                MODERN_BENIGN_MBOX=missing,
                OPTIONAL_URLSCAN_SCANS=missing,
                OPTIONAL_CLOUD_CAPTURES_DIR=missing,
            ):
                report = run_all_validation_gates()

        self.assertTrue(report["all_gates_passed"], msg=json.dumps(report["gates"], indent=2))
        gates = report["gates"]
        self.assertEqual(gates["gate_1_historical_anchor_backtest"]["tier1_confirmed_clusters"], 3)

        g3 = gates["gate_3_real_benign_contrast_set"]
        self.assertEqual(g3["source"], "deterministic_enterprise_fallback")
        self.assertEqual(g3["benign_emails_evaluated"], 500)
        self.assertEqual(g3["false_positive_clusters"], 0)

        g5 = gates["gate_5_wild_corpus_discovery"]
        self.assertTrue(g5["passed"])
        self.assertEqual(g5["source"], "deterministic_wild_fallback")
        self.assertGreaterEqual(g5["wild_clusters_discovered"], 3)
        self.assertGreaterEqual(g5["modern_clusters_discovered"], 1)

        g6 = gates["gate_6_urlscan_web_bundle_clustering"]
        self.assertTrue(g6["passed"])
        self.assertEqual(g6["source"], "deterministic_urlscan_fallback")

        g7 = gates["gate_7_multi_platform_cloud_captures"]
        self.assertTrue(g7["passed"])
        self.assertEqual(g7["source"], "deterministic_cloud_fallback")

        g8 = gates["gate_8_modern_2024_2025_benign_contrast"]
        self.assertTrue(g8["passed"])
        self.assertEqual(g8["source"], "deterministic_modern_benign_fallback")

        g9 = gates["gate_9_adversarial_evasion_stress_test"]
        self.assertTrue(g9["passed"])
        self.assertEqual(g9["max_empirical_vs_analytic_error"], 0)


class CooperativePluginRegistryTests(unittest.TestCase):
    def test_default_plugins_and_custom_registration(self):
        reg = InvariantPluginRegistry.default_registry()
        self.assertGreaterEqual(len(reg.list_plugins()), 3)

        @reg.register(
            "PLUGIN_CUSTOM_X_HEADER",
            module="luredna",
            invariant_family="custom_header",
            description="Detects custom test kit header",
            author="coop_analyst",
        )
        def _custom_hdr(art: ArtifactRecord) -> list[EvidenceRecord]:
            if "X-Kit-Tag: test" in art.raw_mime:
                return [
                    EvidenceRecord.build(
                        artifact_id=art.artifact_id,
                        module="luredna",
                        stage="stage_1_delivery",
                        invariant_id="INV_CUSTOM_KIT_TAG",
                        invariant_family="custom_header",
                        value_norm="test_kit_tag",
                        raw_locator="mime:L1-L1",
                        verbatim_excerpt="X-Kit-Tag: test",
                    )
                ]
            return []

        eml_1 = (
            "X-Kit-Tag: test\n"
            "X-Mailer: Microsoft Outlook Express\n"
            "Message-ID: <00001a2b3c4d$00005e6f$00007a8b@mail.invalid>\n"
            'Content-Type: multipart/mixed; boundary="===_SecAtt_000_abcdefghijkl"\n\n'
            "--===_SecAtt_000_abcdefghijkl\n"
        )
        eml_2 = (
            "X-Mailer: AOL 7.0 for Windows US sub 118\n"
            "X-MSMail-Priority: Normal\n"
            "Content-Type: text/plain\n\nHi\n"
        )
        recs1 = reg.run_for_module("luredna", ArtifactRecord("P-1", "email_mime", "2026-10-01T00:00:00Z", raw_mime=eml_1))
        vals1 = {(r.invariant_id, r.value_norm) for r in recs1}
        self.assertIn(("INV_CUSTOM_KIT_TAG", "test_kit_tag"), vals1)
        self.assertIn(("INV_HEADER_FORGED_MAILER", "bare_outlook_express_no_version"), vals1)
        self.assertIn(("INV_MESSAGE_ID_RATWARE_GRAMMAR", "zero_padded_dollar_hex_msgid"), vals1)
        self.assertIn(("INV_MIME_BOUNDARY_GRAMMAR", "secatt_000_alpha_boundary"), vals1)

        recs2 = reg.run_for_module("luredna", ArtifactRecord("P-2", "email_mime", "2026-10-01T00:00:00Z", raw_mime=eml_2))
        self.assertTrue(
            any(r.value_norm == "aol_mailer_vs_x_msmail_priority" for r in recs2)
        )

        gate_html = (
            '<svg onload="window.location=\'https://evil.invalid\'"></svg>'
            '<a href="https://login.invalid/auth?redirect_uri=https%253A%252F%252Fevil.invalid">Go</a>'
        )
        gate_recs = reg.run_for_module(
            "gatelens",
            ArtifactRecord("P-3", "web_gate_html_js", "2026-10-01T00:00:00Z", raw_html_js=gate_html),
        )
        gvals = {(r.invariant_id, r.value_norm) for r in gate_recs}
        self.assertIn(("INV_SVG_ACTIVE_REDIRECT", "svg_inline_script_redirect"), gvals)
        self.assertIn(("INV_OAUTH_REDIRECT_CHAIN", "oauth_double_encoded_redirect"), gvals)


class AdapterAndHMACPrivacyTests(unittest.TestCase):
    def test_hmac_scrubbing_preserves_structural_extraction_without_victim_pii(self):
        tok = HMACPrivacyTokenizer("test-ephemeral-key-2026")
        raw_mime = (
            "Received: from relay.invalid ([198.51.100.10])\n"
            "\tby mx.target.invalid with ESMTPS id abc for <vip-exec@target-corp.invalid>; Tue, 10 Nov 2026 09:00:00 Z\n"
            "From: Notice <sender@lure.invalid>\n"
            "To: VIP Exec <vip-exec@target-corp.invalid>,\n"
            "\tAudit <cc-exec@target-corp.invalid>\n"
            "X-Mailer: Apple Mail (2.3774.200.91)\n"
            'Content-Type: multipart/alternative; boundary="===============1234567890123456789=="\n\n'
            "--===============1234567890123456789==\n"
            "Content-Type: text/html\n\n<html><body><p>Body</p></body></html>\n"
        )
        events = [
            {
                "event_id": "evt-1",
                "timestamp_utc": "2026-11-10T09:00:00Z",
                "operation": "UserLoggedIn",
                "user_principal": "vip-exec@target-corp.invalid",
                "user_id": "raw-uid-999",
                "tenant_id": "raw-tenant-111",
                "asn_type": "corporate",
                "client_user_agent": "Mozilla/5.0 Chrome/134.0",
            },
            {
                "event_id": "evt-2",
                "timestamp_utc": "2026-11-10T10:00:00Z",
                "operation": "UserLoggedIn",
                "user_principal": "vip-exec@target-corp.invalid",
                "user_id": "raw-uid-999",
                "tenant_id": "raw-tenant-111",
                "grant_type": "refresh_token",
                "client_app": "BAV2ROPC",
                "asn_type": "paas",
                "source_asn_org": "Railway Corporation",
                "client_user_agent": "BAV2ROPC/1.0",
            },
            {
                "event_id": "evt-3",
                "timestamp_utc": "2026-11-10T22:00:00Z",
                "operation": "UserLoggedIn",
                "user_principal": "vip-exec@target-corp.invalid",
                "user_id": "raw-uid-999",
                "tenant_id": "raw-tenant-111",
                "grant_type": "refresh_token",
                "client_app": "BAV2ROPC",
                "asn_type": "paas",
                "source_asn_org": "Railway Corporation",
                "client_user_agent": "BAV2ROPC/1.0",
            },
        ]

        flag_adapter = FrontlineFlagAdapter(tokenizer=tok)
        art = flag_adapter.ingest_flag(
            {
                "case_id": "CASE-77",
                "timestamp_utc": "2026-11-10T22:05:00Z",
                "lure_theme": "DocuSign",
                "raw_mime": raw_mime,
                "identity_events": events,
            }
        )
        self.assertNotIn("vip-exec@target-corp.invalid", art.raw_mime)
        self.assertNotIn("cc-exec@target-corp.invalid", art.raw_mime)
        self.assertNotIn("raw-uid-999", json.dumps(art.identity_events))
        self.assertNotIn("raw-tenant-111", json.dumps(art.identity_events))
        self.assertTrue(art.identity_events[0]["user_principal"].startswith("upn:hmac_"))

        # Structural extraction remains fully intact after HMAC scrubbing
        lure_recs = LureDNAExtractor().extract(art)
        ghost_recs = GhostTraceExtractor().extract(art)
        self.assertTrue(any(r.invariant_id == "INV_MIME_BOUNDARY_MAILER_CONTRADICTION" for r in lure_recs))
        self.assertTrue(any(r.invariant_id == "INV_POSTAUTH_BORROWED_TOKEN_IDENTITY_COLLAPSE" for r in ghost_recs))
        self.assertTrue(any(r.invariant_id == "INV_POSTAUTH_PAAS_BAV2ROPC_CADENCE" for r in ghost_recs))

        batch = WarehouseBatchAdapter(tokenizer=tok)
        cand, ben = batch.ingest_window(
            [{"case_id": "W1", "raw_mime": raw_mime}],
            [{"case_id": "B1", "raw_mime": raw_mime}],
        )
        self.assertEqual(len(cand), 1)
        self.assertEqual(len(ben), 1)
        self.assertNotIn("vip-exec@target-corp.invalid", ben[0].raw_mime)


class BoundedAICitationVerifierTests(unittest.TestCase):
    def test_deobfuscate_string_array_and_reject_hallucinations(self):
        script = (
            'const _0x4a2f = ["ipapi.is", ".hp-trap", "/oauth2/v2.0/devicecode"];\n'
            'fetch("https://" + _0x4a2f[0x0] + "/json");\n'
            'if (document.querySelector(_0x4a2f[1]).value) return;\n'
        )
        art = ArtifactRecord("AI-1", "web_gate_html_js", "2026-11-10T00:00:00Z", raw_html_js=script)
        verified, rejections = deobfuscate_string_array_js(art)
        self.assertEqual(rejections, [])
        vals = {(r.invariant_id, r.value_norm) for r in verified}
        self.assertIn(("INV_GATE_ASN_GEO_LOOKUP", "asn_lookup:ipapi.is"), vals)
        self.assertIn(("INV_GATE_CSS_HONEYPOT_TRAP", "css_hp_trap"), vals)

        # Hallucination rejection checks
        bad_proposals = [
            ProposedJSInvariant("INV_UNKNOWN_FAKE", "x", 0, 10, "const _0x4a"),
            ProposedJSInvariant("INV_GATE_ASN_GEO_LOOKUP", "asn_lookup:ipapi.is", -1, 10, "const _0x4a"),
            ProposedJSInvariant("INV_GATE_ASN_GEO_LOOKUP", "asn_lookup:ipapi.is", 0, 20, "nonexistent_substring"),
            ProposedJSInvariant(
                "INV_GATE_WEBCRYPTO_AES_GCM_WORKER",
                "webcrypto_aes_gcm",
                0,
                30,
                "const _0x4a2f =",
                resolved_tokens=["AES-GCM"],  # AES-GCM does not exist in raw script
            ),
            ProposedJSInvariant(
                "INV_GATE_WEBCRYPTO_AES_GCM_WORKER",
                "webcrypto_aes_gcm",
                0,
                30,
                "const _0x4a2f =",
                resolved_tokens=["ipapi.is"],  # exists in script, wrong evidence for WebCrypto
            ),
        ]
        ver2, rej2 = verify_ai_proposals(art, bad_proposals)
        self.assertEqual(ver2, [])
        reasons = [r["reason"] for r in rej2]
        self.assertEqual(
            reasons,
            [
                "unregistered_invariant_id",
                "invalid_byte_span",
                "hallucinated_citation_mismatch",
                "hallucinated_resolved_token",
                "citation_lacks_invariant_evidence",
            ],
        )


class ModernInvariantsAndDispositionTests(unittest.TestCase):
    def test_modern_phpmailer_coupled_md5_python_and_java_auth_paradoxes(self):
        reg = InvariantPluginRegistry.default_registry()
        lure = LureDNAExtractor()

        phpmailer_mime = (
            "Authentication-Results: mx.test.invalid; spf=pass; dkim=pass\n"
            "From: HR <hr@relay.invalid>\n"
            "To: Staff <staff@org.invalid>\n"
            "Message-ID: <9d4e2a11c30f8b77e5612a99c0044b11@relay.invalid>\n"
            'Content-Type: multipart/alternative; boundary="b1_9d4e2a11c30f8b77e5612a99c0044b11"\n\n'
            "--b1_9d4e2a11c30f8b77e5612a99c0044b11\n"
            "Content-Type: text/html\n\n<html><body><p>Test</p></body></html>\n"
        )
        art1 = ArtifactRecord("MOD-PHP", "email_mime", "2026-11-20T00:00:00Z", raw_mime=phpmailer_mime)
        recs1 = lure.extract(art1) + reg.run_for_module("luredna", art1)
        vals1 = {(r.invariant_id, r.value_norm) for r in recs1}
        self.assertIn(("INV_MIME_BOUNDARY_GRAMMAR", "phpmailer_b1_md5_hex32"), vals1)
        self.assertIn(("INV_MESSAGE_ID_RATWARE_GRAMMAR", "md5_hex32_localpart_msgid"), vals1)
        self.assertIn(("INV_COUPLED_BOUNDARY_MSGID_GRAMMAR", "phpmailer_coupled_md5_boundary_msgid"), vals1)
        self.assertIn(("INV_AUTH_RELAY_SERIALIZER_PARADOX", "spf_dkim_pass_with_phpmailer_md5"), vals1)

        py_mime = (
            "Authentication-Results: mx.test.invalid; spf=pass; dkim=pass\n"
            "Message-ID: <176912345678.24190.8923410982341209123@worker.local>\n"
            'Content-Type: multipart/mixed; boundary="===============9048172635401928374=="\n\nHi\n'
        )
        art2 = ArtifactRecord("MOD-PY", "email_mime", "2026-11-20T00:00:00Z", raw_mime=py_mime)
        recs2 = lure.extract(art2) + reg.run_for_module("luredna", art2)
        vals2 = {(r.invariant_id, r.value_norm) for r in recs2}
        self.assertIn(("INV_MESSAGE_ID_RATWARE_GRAMMAR", "python_stdlib_make_msgid"), vals2)
        self.assertIn(("INV_AUTH_RELAY_SERIALIZER_PARADOX", "spf_dkim_pass_with_python_stdlib"), vals2)

        java_mime = (
            "Authentication-Results: mx.test.invalid; spf=pass; dkim=pass\n"
            "Message-ID: <autogen-java-12345678-1234-1234-1234-1234567890ab@mailer.invalid>\n\nHi\n"
        )
        art3 = ArtifactRecord("MOD-JAVA", "email_mime", "2026-11-20T00:00:00Z", raw_mime=java_mime)
        recs3 = reg.run_for_module("luredna", art3)
        vals3 = {(r.invariant_id, r.value_norm) for r in recs3}
        self.assertIn(("INV_MESSAGE_ID_RATWARE_GRAMMAR", "autogen_java_uuid_msgid"), vals3)
        self.assertIn(("INV_AUTH_RELAY_SERIALIZER_PARADOX", "spf_dkim_pass_with_autogen_java_kit"), vals3)

    def test_disposition_engine_wilson_entropy_and_counterfactuals(self):
        ub_zero = wilson_upper_bound(0, 2750)
        self.assertGreater(ub_zero, 0.0)
        self.assertLess(ub_zero, 0.002)
        self.assertEqual(compute_family_entropy({"a": 2, "b": 2}), 1.0)
        self.assertEqual(compute_family_entropy({}), 0.0)

        engine = DispositionEngine()
        art = ArtifactRecord("DISP-01", "email_mime", "2026-11-20T00:00:00Z")

        # Empty -> TIER_4_BENIGN_SUPPRESSED
        v_empty = engine.evaluate_artifact(art, [])
        self.assertEqual(v_empty.tier, TIER_4_BENIGN_SUPPRESSED)
        self.assertEqual(v_empty.counterfactual.families_to_break_tier2, 0)

        # Passive-only benign pair (LLR < 10.2) -> TIER_3_STRUCTURAL_ANOMALY_HOLD
        passive_recs = [
            EvidenceRecord.build(
                artifact_id="DISP-01",
                module="luredna",
                stage="stage_1_delivery",
                invariant_id="INV_DOM_TAG_PAIR_SKELETON",
                invariant_family="dom_skeleton",
                value_norm="simhash64:1111",
                raw_locator="dom:/html",
                verbatim_excerpt="<html>",
            ),
            EvidenceRecord.build(
                artifact_id="DISP-01",
                module="luredna",
                stage="stage_1_delivery",
                invariant_id="INV_MIME_BOUNDARY_GRAMMAR",
                invariant_family="mime_transport",
                value_norm="javamail_part",
                raw_locator="mime:L1-L1",
                verbatim_excerpt="Part",
            ),
        ]
        for rec in passive_recs:
            rec.benign_prevalence = 0.0011
        v_passive = engine.evaluate_artifact(art, passive_recs)
        self.assertEqual(v_passive.tier, TIER_3_STRUCTURAL_ANOMALY_HOLD)

        # Cross-stage multi-family kit -> TIER_1_CONFIRMED_PHAAS_CAMPAIGN with counterfactual cost
        kit_recs = [
            EvidenceRecord.build(artifact_id="DISP-01", module="luredna", stage="stage_1_delivery", invariant_id="INV_AUTH_RELAY_SERIALIZER_PARADOX", invariant_family="auth_paradox", value_norm="spf_dkim_pass_with_python_stdlib", raw_locator="mime:L1", verbatim_excerpt="spf=pass"),
            EvidenceRecord.build(artifact_id="DISP-01", module="luredna", stage="stage_1_delivery", invariant_id="INV_MIME_BOUNDARY_MAILER_CONTRADICTION", invariant_family="mime_transport", value_norm="python_vs_apple", raw_locator="mime:L2", verbatim_excerpt="Apple Mail"),
            EvidenceRecord.build(artifact_id="DISP-01", module="gatelens", stage="stage_2_gate_cloaking", invariant_id="INV_GATE_CSS_HONEYPOT_TRAP", invariant_family="gate_evasion", value_norm="css_hp_trap", raw_locator="js:byte_1..9", verbatim_excerpt=".hp-trap"),
            EvidenceRecord.build(artifact_id="DISP-01", module="ghosttrace", stage="stage_4_token_lifecycle", invariant_id="INV_POSTAUTH_SILENT_NO_DEVICE_MFA", invariant_family="token_persistence", value_norm="silent_no_device_mfa", raw_locator="telemetry:e1", verbatim_excerpt="NO_DEVICE"),
        ]
        v_kit = engine.evaluate_artifact(art, kit_recs)
        self.assertEqual(v_kit.tier, TIER_1_CONFIRMED_PHAAS_CAMPAIGN)
        self.assertTrue(v_kit.has_auth_paradox)
        self.assertGreaterEqual(v_kit.counterfactual.families_to_break_tier2, 3)
        self.assertEqual(v_kit.to_dict()["counterfactual"]["families_to_break_tier1"], 1)

    def test_iter_mbox_messages_reads_synthetic_mbox(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            mbox_path = Path(tmpdir) / "sample.mbox"
            mbox_path.write_text(
                "From sender@example.invalid Mon Jan  1 00:00:00 2025\n"
                "Subject: One\n\nBody One\n"
                "From sender@example.invalid Mon Jan  2 00:00:00 2025\n"
                "Subject: Two\n\nBody Two\n",
                encoding="utf-8",
            )
            msgs = list(iter_mbox_messages(mbox_path))
            self.assertEqual(len(msgs), 2)
            self.assertIn("Subject: One", msgs[0])
            self.assertIn("Subject: Two", msgs[1])

    def test_shadow_batch_cli_and_dossier_generation(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)
            cand_jsonl = tmp / "candidates.jsonl"
            ben_mbox = tmp / "benign.mbox"
            out_dossier = tmp / "shadow_dossier.html"
            out_json = tmp / "shadow_summary.json"

            sample_recs = []
            for idx in (1, 2):
                hx = "a1b2c3d4e5f60718293a4b5c6d7e8f90"
                sample_recs.append(
                    json.dumps(
                        {
                            "case_id": f"SHAD-{idx}",
                            "timestamp_utc": "2026-11-20T12:00:00Z",
                            "lure_theme": f"Theme-{idx}",
                            "raw_mime": (
                                f"Authentication-Results: mx.org.invalid; spf=pass; dkim=pass\n"
                                f"To: vip-user-{idx}@enterprise.invalid\n"
                                f"Message-ID: <{hx}@relay-{idx}.invalid>\n"
                                f'Content-Type: multipart/alternative; boundary="b1_{hx}"\n\n'
                                f"--b1_{hx}\nContent-Type: text/html\n\n"
                                f"<html><body><p>Doc {idx}</p></body></html>\n"
                            ),
                        }
                    )
                )
            cand_jsonl.write_text("\n".join(sample_recs) + "\n", encoding="utf-8")

            ben_lines = []
            for bidx in range(40):
                ben_lines.append(
                    f"From mailer@clean.invalid Fri Nov 20 00:00:00 2026\n"
                    f"To: reader-{bidx}@enterprise.invalid\n"
                    f'Content-Type: multipart/alternative; boundary="----=_NextPart_{bidx:03d}"\n\n'
                    f"Clean bulletin {bidx}\n"
                )
            ben_mbox.write_text("\n".join(ben_lines), encoding="utf-8")

            rc = strata_cli_main(
                [
                    "--shadow-batch",
                    str(cand_jsonl),
                    "--benign-baseline",
                    str(ben_mbox),
                    "--out-dossier",
                    str(out_dossier),
                    "--export-json",
                    str(out_json),
                    "--hmac-salt",
                    "test-salt-99",
                ]
            )
            self.assertEqual(rc, 0)
            summary = json.loads(out_json.read_text(encoding="utf-8"))
            self.assertEqual(summary["candidates_evaluated"], 2)
            self.assertEqual(summary["clusters_discovered"], 1)
            self.assertNotIn("vip-user-1@enterprise.invalid", out_json.read_text(encoding="utf-8"))

            dossier = out_dossier.read_text(encoding="utf-8")
            self.assertIn("Project STRATA", dossier)
            self.assertIn("STRATA-CLU-001", dossier)
            self.assertEqual(
                len(re.findall(r"<(?:script[^>]+?src|link[^>]+?href)\s*=\s*[\"']https?://", dossier, re.I)),
                0,
            )
