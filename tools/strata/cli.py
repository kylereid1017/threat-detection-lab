"""Command-line entry point for Project STRATA."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from tools.strata.eval_gates import run_all_validation_gates
from tools.strata.gatelens import GateLensExtractor
from tools.strata.luredna import LureDNAExtractor
from tools.strata.models import ArtifactRecord
from tools.strata.shadow import run_shadow_batch
from tools.strata.workbench import build_workbench_html


def _print_gate_report(report: dict) -> None:
    print("=== Project STRATA — Attribution, Disposition & 9 Validation Gates ===")
    skip_keys = {
        "passed",
        "kit_evolution_diff",
        "suppressed_supernodes",
        "suppressed_modern_supernodes",
        "top_wild_clusters",
        "top_modern_clusters",
        "multi_host_summaries",
        "platform_results",
        "campaign_trajectories",
        "cross_stage_bridge",
    }
    for gate_name, details in report["gates"].items():
        status = "PASS" if details["passed"] else "FAIL"
        print(f"[{status}] {gate_name}")
        for key, val in details.items():
            if key in skip_keys:
                continue
            print(f"       {key}: {val}")

    print("\n--- Recovered Anchor Clusters & Disposition Verdicts ---")
    for clu in report["clusters"]:
        disp = clu.get("disposition", {})
        cf = disp.get("counterfactual", {})
        print(
            f" * {clu['cluster_id']} ({clu['campaign_label']}): "
            f"tier={disp.get('tier')} LLR={disp.get('benign_llr')} "
            f"H={disp.get('family_entropy_bits')}b evasion_cost={cf.get('families_to_break_tier2')} fams"
        )
        if clu["proofs"]:
            print(f"   sample_proof: {clu['proofs'][0]['explanation']}")

    diff = report["gates"]["gate_2_cross_theme_v1_v2_holdout"]["kit_evolution_diff"]
    print(f"\n--- Kit Evolution Diff ({diff['campaign_label']}) ---")
    print(f" {diff['summary']}")
    print(f" Added hardening: {diff['added_hardening_invariants']}")

    wild_gate = report["gates"].get("gate_5_wild_corpus_discovery", {})
    if wild_gate.get("top_modern_clusters"):
        print("\n--- Modern 2024-2025 Nazario Phishing Clusters ---")
        for mc in wild_gate["top_modern_clusters"][:6]:
            invs = [(i["invariant_id"], i["value_norm"], i["member_count"]) for i in mc["core_invariants"][:3]]
            print(f" * {mc['cluster_id']}: n={mc['member_count']} tier={mc['disposition_tier']} LLR={mc['benign_llr']} core={invs}")
    bridge = wild_gate.get("cross_stage_bridge")
    if bridge:
        print(
            f"   cross_stage_bridge: raw_frag={bridge['raw_fragment_url_emails']} -> qp_unfolded_frag={bridge['qp_unfolded_fragment_url_emails']} "
            f"gateway_emails={bridge['ephemeral_gateway_emails']} breakdown={bridge['ephemeral_gateway_url_breakdown']}"
        )

    if wild_gate.get("top_wild_clusters"):
        print("\n--- Top Historical Wild Corpus Clusters ---")
        for wc in wild_gate["top_wild_clusters"][:5]:
            invs = [(i["invariant_id"], i["value_norm"], i["member_count"]) for i in wc["core_invariants"][:3]]
            print(f" * {wc['cluster_id']}: n={wc['member_count']} core={invs}")

    gate6 = report["gates"].get("gate_6_urlscan_web_bundle_clustering", {})
    if gate6.get("multi_host_summaries"):
        print("\n--- Gate 6 URLScan Multi-Host Kits ---")
        for wk in gate6["multi_host_summaries"][:5]:
            print(f" * {wk['cluster_id']}: scans={wk['scan_count']} hosts={wk['hosts']} platforms={wk['platforms']}")

    gate7 = report["gates"].get("gate_7_multi_platform_cloud_captures", {})
    if gate7.get("platform_results"):
        print("\n--- Gate 7 Live Cloud Captures ---")
        for pr in gate7["platform_results"]:
            print(f" * {pr['platform']}: collapse={pr['identity_collapse_detected']} norm={pr['value_norm']}")

    gate9 = report["gates"].get("gate_9_adversarial_evasion_stress_test", {})
    if gate9.get("campaign_trajectories"):
        print("\n--- Gate 9 Adversarial Evasion Stress-Test ---")
        for tr in gate9["campaign_trajectories"]:
            print(
                f" * {tr['cluster_id']}: analytic_k={tr['analytic_families_to_break_tier2']} "
                f"empirical_k={tr['empirical_drop_step']} err={tr['empirical_minus_analytic_error']}"
            )

    print(f"\nOverall Verdict: {'ALL 9 GATES PASSED' if report['all_gates_passed'] else 'FAILED'}")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Project STRATA PhaaS Attribution CLI")
    parser.add_argument("--run-gates", action="store_true", help="Execute all 9 validation gates")
    parser.add_argument("--build-workbench", action="store_true", help="Build living offline HTML workbench from 9-gate results")
    parser.add_argument("--workbench-out", type=Path, default=None, help="Optional output path for --build-workbench")
    parser.add_argument("--shadow-batch", type=Path, default=None, help="Run turnkey HMAC-scrubbed batch clustering on local .jsonl/.mbox/.eml/dir")
    parser.add_argument("--benign-baseline", type=Path, default=None, help="Optional custom benign baseline for --shadow-batch")
    parser.add_argument("--out-dossier", type=Path, default=None, help="Optional self-contained HTML triage dossier output for --shadow-batch")
    parser.add_argument("--hmac-salt", type=str, default="strata-shadow-ephemeral-salt", help="Session HMAC salt for --shadow-batch")
    parser.add_argument("--export-json", type=Path, help="Optional JSON output path")
    parser.add_argument("--inspect-eml", type=Path, help="Inspect a single local .eml file")
    parser.add_argument("--inspect-gate", type=Path, help="Inspect a single local HTML/JS gate file")
    args = parser.parse_args(argv)

    if args.shadow_batch is not None:
        summary = run_shadow_batch(
            args.shadow_batch,
            benign_path=args.benign_baseline,
            hmac_salt=args.hmac_salt,
            out_dossier=args.out_dossier,
            export_json=args.export_json,
        )
        print(
            f"Shadow batch complete: candidates={summary['candidates_evaluated']} "
            f"clusters={summary['clusters_discovered']} tiers={summary['tier_breakdown']}"
        )
        if args.out_dossier:
            print(f"Wrote shadow triage dossier to {args.out_dossier}")
        return 0

    if args.inspect_eml or args.inspect_gate:
        all_records = []
        if args.inspect_eml:
            raw_mime = args.inspect_eml.read_text(encoding="utf-8", errors="replace")
            art = ArtifactRecord(
                artifact_id=args.inspect_eml.stem,
                artifact_type="email_mime",
                timestamp_utc="2026-11-19T00:00:00Z",
                raw_mime=raw_mime,
            )
            all_records.extend(LureDNAExtractor().extract(art))
        if args.inspect_gate:
            raw_html = args.inspect_gate.read_text(encoding="utf-8", errors="replace")
            art = ArtifactRecord(
                artifact_id=args.inspect_gate.stem,
                artifact_type="web_gate_html_js",
                timestamp_utc="2026-11-19T00:00:00Z",
                raw_html_js=raw_html,
            )
            all_records.extend(GateLensExtractor().extract(art))
        payload = [r.to_dict() for r in all_records]
        if args.export_json:
            args.export_json.parent.mkdir(parents=True, exist_ok=True)
            args.export_json.write_text(json.dumps(payload, indent=2), encoding="utf-8")
        else:
            print(json.dumps(payload, indent=2))
        return 0

    if not args.run_gates and not args.build_workbench:
        parser.print_help()
        return 0

    report = run_all_validation_gates()
    _print_gate_report(report)
    if args.export_json:
        args.export_json.parent.mkdir(parents=True, exist_ok=True)
        args.export_json.write_text(json.dumps(report, indent=2), encoding="utf-8")
        print(f"Exported JSON report to {args.export_json}")
    if args.build_workbench:
        wb_path = build_workbench_html(report, args.workbench_out)
        print(f"Built living HTML workbench at {wb_path}")
    return 0 if report["all_gates_passed"] else 1


if __name__ == "__main__":
    sys.exit(main())
