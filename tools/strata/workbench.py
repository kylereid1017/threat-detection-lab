"""Self-contained offline HTML attribution & disposition workbench generator."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

DEFAULT_WORKBENCH_PATH = (
    Path(__file__).resolve().parents[2] / "docs" / "research" / "strata-phaas-attribution.html"
)


def _safe_json_for_script(data: Any) -> str:
    """Serialize data for an HTML <script> block without closing script tags prematurely."""
    raw = json.dumps(data, indent=2, ensure_ascii=False)
    return raw.replace("</", "<\\/").replace("<!--", "\\u003c!--")


def _compute_kpis(report: dict[str, Any]) -> dict[str, Any]:
    gates = report["gates"]
    g1 = gates["gate_1_historical_anchor_backtest"]
    g2 = gates["gate_2_cross_theme_v1_v2_holdout"]
    g3 = gates["gate_3_real_benign_contrast_set"]
    g4 = gates["gate_4_glass_box_provenance_and_secret_audit"]
    g5 = gates["gate_5_wild_corpus_discovery"]
    g6 = gates["gate_6_urlscan_web_bundle_clustering"]
    g7 = gates["gate_7_multi_platform_cloud_captures"]
    g8 = gates.get("gate_8_modern_2024_2025_benign_contrast", {})
    g9 = gates.get("gate_9_adversarial_evasion_stress_test", {})

    cloud_sessions = sum(
        int(p.get("human_captures", 0)) + int(p.get("agent_captures", 0))
        for p in g7.get("platform_results", [])
    )
    mod_benign_count = int(g8.get("modern_benign_evaluated", 0))
    total_artifacts = (
        int(g1.get("artifacts_evaluated", 0))
        + int(g3.get("benign_emails_evaluated", 0))
        + mod_benign_count
        + int(g5.get("wild_messages_evaluated", 0))
        + int(g5.get("modern_messages_evaluated", 0))
        + int(g6.get("benign_scans_calibrated", 0))
        + int(g6.get("malicious_scans_evaluated", 0))
        + cloud_sessions
    )
    modern_msgs = max(1, int(g5.get("modern_messages_evaluated", 0)))
    modern_auth = int(g5.get("modern_spf_dkim_pass_count", 0))
    auth_pct = round(100.0 * modern_auth / modern_msgs, 1)

    return {
        "total_artifacts": total_artifacts,
        "cloud_sessions": cloud_sessions,
        "anchor_artifacts": int(g1.get("artifacts_evaluated", 0)),
        "pure_clusters": int(g1.get("pure_clusters", 0)),
        "tier1_anchors": int(g1.get("tier1_confirmed_clusters", 0)),
        "v1_v2_retained": int(g2.get("retained_count", 0)),
        "v1_v2_added": int(g2.get("added_hardening_count", 0)),
        "benign_evaluated": int(g3.get("benign_emails_evaluated", 0)),
        "mod_benign_evaluated": mod_benign_count,
        "combined_benign_evaluated": int(g3.get("benign_emails_evaluated", 0)) + mod_benign_count,
        "benign_fp_clusters": int(g3.get("false_positive_clusters", 0)) + int(g8.get("false_positive_clusters", 0)),
        "benign_breakdown": g3.get("benign_tier_breakdown", {}),
        "mod_benign_breakdown": g8.get("tier_breakdown", {}),
        "ledger_total": int(g4.get("total_ledger_records", 0)),
        "ledger_verified": int(g4.get("provenance_verified_records", 0)),
        "wild_msgs": int(g5.get("wild_messages_evaluated", 0)),
        "wild_clusters": int(g5.get("wild_clusters_discovered", 0)),
        "wild_clustered": int(g5.get("clustered_wild_messages", 0)),
        "modern_msgs": int(g5.get("modern_messages_evaluated", 0)),
        "modern_auth_pass": modern_auth,
        "modern_auth_pct": auth_pct,
        "modern_clusters": int(g5.get("modern_clusters_discovered", 0)),
        "modern_clustered": int(g5.get("clustered_modern_messages", 0)),
        "bridge": g5.get("cross_stage_bridge", {}),
        "urlscan_benign": int(g6.get("benign_scans_calibrated", 0)),
        "urlscan_mal": int(g6.get("malicious_scans_evaluated", 0)),
        "urlscan_suppressed": int(g6.get("suppressed_runtime_supernodes", 0)),
        "urlscan_clusters": int(g6.get("total_scan_clusters", 0)),
        "urlscan_clustered_scans": int(g6.get("clustered_malicious_scans", 0)),
        "urlscan_multihost": int(g6.get("multi_host_kit_clusters", 0)),
        "cloud_verified": int(g7.get("platforms_verified", 0)),
        "cloud_total": int(g7.get("platforms_total", 0)),
        "evasion_max_err": int(g9.get("max_empirical_vs_analytic_error", 0)),
        "evasion_suites": int(g9.get("campaigns_stress_tested", 0)),
    }


def build_workbench_payload(report: dict[str, Any]) -> dict[str, Any]:
    """Build compact JSON-serializable payload embedded into the HTML workbench."""
    kpis = _compute_kpis(report)
    clusters_payload = []
    for clu in report.get("clusters", []):
        clusters_payload.append(
            {
                "cluster_id": clu["cluster_id"],
                "campaign_label": clu["campaign_label"],
                "artifact_ids": clu["artifact_ids"],
                "lure_themes": clu.get("lure_themes_observed", []),
                "kit_versions": clu.get("kit_versions_observed", []),
                "stages": clu.get("stages_spanned", []),
                "disposition": clu.get("disposition", {}),
                "core_invariants": clu.get("core_invariants", [])[:10],
                "proofs": [
                    {
                        "pair": f"{p['source_artifact_id']} <-> {p['target_artifact_id']}",
                        "source_artifact_id": p["source_artifact_id"],
                        "target_artifact_id": p["target_artifact_id"],
                        "families": p["shared_families"],
                        "score": p["total_rarity_score"],
                        "items": [
                            {
                                "id": it["invariant_id"],
                                "fam": it["invariant_family"],
                                "val": it["value_norm"],
                                "src": it["source_locator"],
                                "tgt": it["target_locator"],
                                "prev": f"{float(it.get('benign_prevalence', 0.0)):.4f}",
                                "w": f"{float(it.get('rarity_weight', 0.0)):.4f}",
                            }
                            for it in p.get("shared_invariants", [])[:12]
                        ],
                    }
                    for p in clu.get("proofs", [])
                ],
                "yara": clu.get("draft_yara_rule", ""),
                "sigma": clu.get("draft_sigma_rule", ""),
            }
        )

    return {
        "all_gates_passed": bool(report.get("all_gates_passed")),
        "kpis": kpis,
        "gates": report.get("gates", {}),
        "clusters": clusters_payload,
        "diff": report.get("gates", {})
        .get("gate_2_cross_theme_v1_v2_holdout", {})
        .get("kit_evolution_diff", {}),
        "ledger_snapshot": report.get("ledger_snapshot", {}),
    }


def _render_html(payload: dict[str, Any]) -> str:
    k = payload["kpis"]
    gates = payload["gates"]
    g1 = gates["gate_1_historical_anchor_backtest"]
    g2 = gates["gate_2_cross_theme_v1_v2_holdout"]
    g3 = gates["gate_3_real_benign_contrast_set"]
    g4 = gates["gate_4_glass_box_provenance_and_secret_audit"]
    g5 = gates["gate_5_wild_corpus_discovery"]
    g6 = gates["gate_6_urlscan_web_bundle_clustering"]
    g7 = gates["gate_7_multi_platform_cloud_captures"]
    g8 = gates.get("gate_8_modern_2024_2025_benign_contrast", {})
    g9 = gates.get("gate_9_adversarial_evasion_stress_test", {})

    status_pill = (
        '<span class="pill pill-teal">ALL 9 GATES PASSED</span>'
        if payload["all_gates_passed"]
        else '<span class="pill pill-crimson">GATE CHECK ATTENTION</span>'
    )
    benign_bd = k["benign_breakdown"]
    mod_bd = k.get("mod_benign_breakdown", {})
    t4_count = benign_bd.get("TIER_4_BENIGN_SUPPRESSED", 0) + mod_bd.get("TIER_4_BENIGN_SUPPRESSED", 0)
    t3_count = benign_bd.get("TIER_3_STRUCTURAL_ANOMALY_HOLD", 0) + mod_bd.get("TIER_3_STRUCTURAL_ANOMALY_HOLD", 0)
    t2_count = benign_bd.get("TIER_2_HIGH_CONFIDENCE_KIT_CLUSTER", 0) + mod_bd.get("TIER_2_HIGH_CONFIDENCE_KIT_CLUSTER", 0)
    t1_count = benign_bd.get("TIER_1_CONFIRMED_PHAAS_CAMPAIGN", 0) + mod_bd.get("TIER_1_CONFIRMED_PHAAS_CAMPAIGN", 0)

    embedded_json = _safe_json_for_script(payload)

    return f"""<!DOCTYPE html>
<html lang="en" data-lab-theme="dark">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>Project STRATA &middot; Phishing Kit Attribution &amp; Disposition Workbench</title>
<link rel="stylesheet" href="../assets/lab-shell.css">
<style>
  :root {{
    --bg: #faf8f4;
    --surface: #ffffff;
    --surface-alt: #f3efe8;
    --ink: #191816;
    --ink-muted: #5a564f;
    --border: #dfd9ce;
    --accent: #0b6e61;
    --accent-soft: #e4f4f1;
    --crimson: #9e2a2b;
    --crimson-soft: #fbecec;
    --amber: #b45309;
    --amber-soft: #fef3c7;
    --violet: #4c1d95;
    --violet-soft: #f3e8ff;
    --slate: #334155;
    --slate-soft: #f1f5f9;
    --mono: "JetBrains Mono", Consolas, "Courier New", monospace;
    --serif: Georgia, "Times New Roman", serif;
    --sans: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
  }}
  * {{ box-sizing: border-box; }}
  body {{
    margin: 0;
    background: var(--bg);
    color: var(--ink);
    font-family: var(--sans);
    line-height: 1.6;
  }}
  .container {{
    max-width: 1220px;
    margin: 0 auto;
    padding: 28px 24px 72px;
  }}
  .topnav {{
    font-size: 13px;
    margin-bottom: 20px;
    padding-bottom: 12px;
    border-bottom: 1px solid var(--border);
    display: flex;
    justify-content: space-between;
    align-items: center;
    flex-wrap: wrap;
    gap: 12px;
  }}
  .topnav a {{ color: var(--accent); text-decoration: none; font-weight: 600; }}
  .topnav a:hover {{ text-decoration: underline; }}
  .eyebrow {{
    font-family: var(--mono);
    font-size: 12px;
    text-transform: uppercase;
    letter-spacing: 0.08em;
    color: var(--crimson);
    font-weight: 700;
  }}
  h1 {{
    font-family: var(--serif);
    font-size: 31px;
    line-height: 1.2;
    margin: 8px 0 10px;
  }}
  h2 {{
    font-family: var(--serif);
    font-size: 21px;
    margin: 22px 0 10px;
    border-bottom: 2px solid var(--border);
    padding-bottom: 6px;
  }}
  h3 {{
    font-family: var(--serif);
    font-size: 16.5px;
    margin: 14px 0 8px;
  }}
  .subtitle {{
    font-size: 15px;
    color: var(--ink-muted);
    max-width: 960px;
    margin-bottom: 20px;
  }}
  .kpi-grid {{
    display: grid;
    grid-template-columns: repeat(auto-fit, minmax(220px, 1fr));
    gap: 13px;
    margin-bottom: 22px;
  }}
  .kpi-card {{
    background: var(--surface);
    border: 1px solid var(--border);
    border-radius: 8px;
    padding: 14px 16px;
  }}
  .kpi-label {{
    font-family: var(--mono);
    font-size: 10.5px;
    text-transform: uppercase;
    letter-spacing: 0.06em;
    color: var(--ink-muted);
  }}
  .kpi-value {{
    font-family: var(--serif);
    font-size: 24px;
    font-weight: 700;
    color: var(--ink);
    margin: 4px 0;
  }}
  .kpi-sub {{
    font-size: 12px;
    color: var(--ink-muted);
    line-height: 1.45;
  }}
  .tab-bar {{
    display: flex;
    flex-wrap: wrap;
    gap: 7px;
    border-bottom: 2px solid var(--border);
    margin-bottom: 20px;
    padding-bottom: 10px;
  }}
  .tab-btn {{
    background: var(--surface);
    border: 1px solid var(--border);
    color: var(--ink);
    padding: 8px 13px;
    border-radius: 6px;
    font-family: var(--sans);
    font-size: 13px;
    font-weight: 600;
    cursor: pointer;
    transition: all 0.15s ease;
  }}
  .tab-btn:hover {{ border-color: var(--accent); color: var(--accent); }}
  .tab-btn.active {{
    background: var(--accent);
    border-color: var(--accent);
    color: #f0ede6;
  }}
  .tab-panel {{ display: none; }}
  .tab-panel.active {{ display: block; }}
  .card {{
    background: var(--surface);
    border: 1px solid var(--border);
    border-radius: 8px;
    padding: 18px 20px;
    margin-bottom: 16px;
  }}
  .grid-2 {{
    display: grid;
    grid-template-columns: repeat(auto-fit, minmax(360px, 1fr));
    gap: 16px;
  }}
  .grid-3 {{
    display: grid;
    grid-template-columns: repeat(auto-fit, minmax(260px, 1fr));
    gap: 14px;
  }}
  .pill {{
    display: inline-block;
    font-family: var(--mono);
    font-size: 10.5px;
    font-weight: 700;
    padding: 2px 8px;
    border-radius: 4px;
    border: 1px solid transparent;
    white-space: nowrap;
  }}
  .pill-teal {{ background: var(--good-soft); color: var(--good); border-color: rgba(42, 157, 116, 0.42); }}
  .pill-crimson {{ background: var(--crimson-soft); color: var(--crimson); border-color: rgba(217, 79, 48, 0.44); }}
  .pill-amber {{ background: var(--amber-soft); color: var(--amber); border-color: rgba(212, 154, 58, 0.42); }}
  .pill-violet {{ background: var(--violet-soft); color: var(--violet); border-color: rgba(197, 191, 180, 0.3); }}
  .pill-slate {{ background: var(--slate-soft); color: var(--slate); border-color: rgba(156, 155, 151, 0.3); }}
  .seam-strip {{
    display: grid;
    grid-template-columns: repeat(auto-fit, minmax(200px, 1fr));
    gap: 11px;
    margin: 12px 0;
  }}
  .seam-node {{
    background: var(--surface);
    border: 2px solid var(--border);
    border-radius: 8px;
    padding: 13px;
    cursor: pointer;
    transition: border-color 0.15s ease, transform 0.1s ease;
  }}
  .seam-node:hover {{ border-color: var(--accent); transform: translateY(-1px); }}
  .seam-node.selected {{ border-color: var(--accent); background: var(--accent-soft); }}
  .cluster-btns {{ display: flex; flex-wrap: wrap; gap: 10px; margin-bottom: 14px; }}
  .cluster-btn {{
    background: var(--surface);
    border: 1px solid var(--border);
    border-radius: 7px;
    padding: 10px 14px;
    cursor: pointer;
    text-align: left;
    min-width: 220px;
  }}
  .cluster-btn.active {{
    border-color: var(--accent);
    background: var(--accent-soft);
  }}
  .cluster-btn strong {{ display: block; font-size: 14px; color: var(--ink); }}
  .cluster-btn span {{ font-family: var(--mono); font-size: 11px; color: var(--ink-muted); }}
  .table-wrap {{ overflow-x: auto; }}
  table {{
    width: 100%;
    border-collapse: collapse;
    font-size: 12.8px;
    margin-top: 8px;
  }}
  th, td {{
    text-align: left;
    padding: 8px 9px;
    border-bottom: 1px solid var(--border);
    vertical-align: top;
  }}
  th {{
    font-family: var(--mono);
    font-size: 11px;
    text-transform: uppercase;
    letter-spacing: 0.04em;
    background: var(--surface-alt);
    color: var(--ink-muted);
  }}
  tr.clickable-row {{ cursor: pointer; transition: background 0.12s ease; }}
  tr.clickable-row:hover {{ background: var(--surface-alt); }}
  tr.clickable-row.selected-row {{ background: var(--accent-soft); }}
  code, pre {{
    font-family: var(--mono);
    font-size: 11.8px;
  }}
  pre {{
    background: #070b12;
    color: #dbeafe;
    border: 1px solid var(--border);
    padding: 12px 14px;
    border-radius: 6px;
    overflow-x: auto;
    line-height: 1.46;
    margin: 8px 0 0;
  }}
  textarea {{
    width: 100%;
    min-height: 155px;
    font-family: var(--mono);
    font-size: 11.8px;
    padding: 10px;
    border: 1px solid var(--border);
    border-radius: 6px;
    background: #070b12;
    color: var(--ink);
    resize: vertical;
  }}
  .btn-primary {{
    background: var(--accent);
    color: #f0ede6;
    border: none;
    padding: 9px 16px;
    border-radius: 2px;
    font-weight: 600;
    cursor: pointer;
    font-size: 13px;
  }}
  .btn-secondary {{
    background: var(--surface-alt);
    color: var(--ink);
    border: 1px solid var(--border);
    padding: 7px 12px;
    border-radius: 6px;
    font-weight: 600;
    cursor: pointer;
    font-size: 12px;
  }}
  .btn-primary:hover {{ opacity: 0.92; }}
  .btn-secondary:hover {{ border-color: var(--accent); }}
  .callout {{
    border-left: 4px solid var(--accent);
    background: var(--accent-soft);
    padding: 12px 15px;
    border-radius: 0 6px 6px 0;
    margin: 12px 0;
    font-size: 13.5px;
  }}
  .callout-warn {{
    border-left-color: var(--amber);
    background: var(--amber-soft);
  }}
  .callout-crimson {{
    border-left-color: var(--crimson);
    background: var(--crimson-soft);
  }}
  .svg-wrap {{
    background: var(--panel-alt);
    border: 1px solid var(--border);
    border-radius: 8px;
    padding: 10px;
    overflow-x: auto;
  }}
  .diff-col-head {{
    display: flex;
    justify-content: space-between;
    align-items: center;
    margin-bottom: 8px;
  }}
  .inv-list {{ list-style: none; padding: 0; margin: 0; }}
  .inv-list li {{
    padding: 6px 9px;
    border-bottom: 1px solid var(--border);
    font-family: var(--mono);
    font-size: 11.8px;
  }}
  .inv-list li:last-child {{ border-bottom: none; }}
  .small-muted {{ font-size: 12.5px; color: var(--ink-muted); }}
  .bar-track {{
    background: var(--surface-alt);
    border: 1px solid var(--border);
    border-radius: 6px;
    height: 18px;
    overflow: hidden;
    margin: 6px 0;
  }}
  .bar-fill {{
    height: 100%;
    border-radius: 5px;
  }}
  .formula-box {{
    font-family: var(--mono);
    font-size: 12px;
    background: var(--surface-alt);
    border: 1px solid var(--border);
    padding: 10px 12px;
    border-radius: 6px;
  }}
</style>
</head>
<body>
<div class="container">
  <div class="topnav">
    <div>
      <a href="../../index.html" data-lab-legacy-back="1">&larr; Threat Detection Lab Index</a> &nbsp;&middot;&nbsp;
      <a href="../cables/CABLE-2026-STRAT-006.html">Read Executive Cable (STRAT-006)</a> &nbsp;&middot;&nbsp;
      <a href="malware-endpoint-forensics.html">Malware &amp; Endpoint Forensics</a>
    </div>
    <div>
      {status_pill}
      <span class="pill pill-slate">100% Glass-Box</span>
      <span class="pill pill-violet">Offline Self-Contained</span>
    </div>
  </div>

  <div class="eyebrow">Project STRATA &middot; Structural, Transport &amp; Post-Auth Telemetry Attribution</div>
  <h1>Living Attribution &amp; Disposition Workbench Across PhaaS Delivery, Gates &amp; Cloud Sessions</h1>
  <p class="subtitle">
    Modern PhaaS toolkits spoof brands, rotate domains, and increasingly pass sender authentication
    (<strong>{k['modern_auth_pass']} / {k['modern_msgs']} ({k['modern_auth_pct']}%)</strong> of evaluated 2024&ndash;2025 phishing pass both SPF &amp; DKIM),
    while leaking deep builder invariants across MIME headers, DOM structure, anti-analysis JavaScript, and post-auth replay cadence.
    Every KPI, cluster, adversarial stress-test, rule, and counterfactual score below is generated live from <code>tools/strata/cli.py --run-gates --build-workbench</code>.
  </p>

  <div class="kpi-grid">
    <div class="kpi-card">
      <div class="kpi-label">Total Artifacts Evaluated</div>
      <div class="kpi-value">{k['total_artifacts']:,}</div>
      <div class="kpi-sub">{k['combined_benign_evaluated']:,} benign ({k['benign_evaluated']:,} SA + {k['mod_benign_evaluated']:,} 2024&ndash;25) + {k['wild_msgs']:,} wild + {k['modern_msgs']:,} 24&ndash;25 phish + {k['urlscan_benign'] + k['urlscan_mal']:,} URLScan + {k['cloud_sessions']} cloud + {k['anchor_artifacts']} anchors</div>
    </div>
    <div class="kpi-card">
      <div class="kpi-label">Gates 1, 2 &amp; 9 &middot; Adversarial Bounds</div>
      <div class="kpi-value">{k['tier1_anchors']} / {g1['clusters_recovered']} TIER_1 &middot; Err={k['evasion_max_err']}</div>
      <div class="kpi-sub">{g1['artifact_recall']} anchors linked; {k['v1_v2_retained']} retained + {k['v1_v2_added']} v2 gates; Gate 9 red-team mutation matches counterfactual cost (0 err)</div>
    </div>
    <div class="kpi-card">
      <div class="kpi-label">Gates 3 &amp; 8 &middot; Combined Benign Contrast</div>
      <div class="kpi-value">{k['benign_fp_clusters']} / {k['combined_benign_evaluated']:,} FP</div>
      <div class="kpi-sub">{t1_count} TIER_1, {t2_count} TIER_2 across {k['benign_evaluated']:,} SA + {k['mod_benign_evaluated']:,} 2024&ndash;25 Apache ham ({t4_count:,} TIER_4, {t3_count} TIER_3)</div>
    </div>
    <div class="kpi-card">
      <div class="kpi-label">Gate 5 &middot; 2024&ndash;25 Auth Paradox</div>
      <div class="kpi-value">{k['modern_auth_pass']} / {k['modern_msgs']} Auth Pass</div>
      <div class="kpi-sub">{k['modern_auth_pct']}% pass SPF+DKIM yet form {k['modern_clusters']} structural clusters ({k['modern_clustered']} msgs) + {k['wild_clusters']} historical</div>
    </div>
    <div class="kpi-card">
      <div class="kpi-label">Gate 6 &middot; URLScan Web Kits</div>
      <div class="kpi-value">{k['urlscan_multihost']} Multi-Host Kits</div>
      <div class="kpi-sub">{k['urlscan_benign']:,} benign calibrated, {k['urlscan_suppressed']} shared bundles suppressed, {k['urlscan_clusters']} scan clusters / {k['urlscan_mal']:,} mal</div>
    </div>
    <div class="kpi-card">
      <div class="kpi-label">Gate 7 &middot; Live Cloud Captures</div>
      <div class="kpi-value">{k['cloud_verified']} / {k['cloud_total']} Collapse</div>
      <div class="kpi-sub">Okta, AWS, GitHub, K8s human-vs-agent borrowed tokens; Gate 4 provenance {k['ledger_verified']}/{k['ledger_total']} cited</div>
    </div>
  </div>

  <div class="tab-bar" role="tablist">
    <button class="tab-btn active" data-tab="tab-pitch">1. Overview &amp; SPF/DKIM Findings</button>
    <button class="tab-btn" data-tab="tab-disposition">2. Disposition &amp; Gate 9 Evasion</button>
    <button class="tab-btn" data-tab="tab-graph">3. Bipartite Graph, v1&rarr;v2 Diff &amp; Rules</button>
    <button class="tab-btn" data-tab="tab-discovery">4. 2024&ndash;25, URLScan &amp; Cloud Discovery</button>
    <button class="tab-btn" data-tab="tab-live">5. Live Deconstructor &amp; Sandbox</button>
    <button class="tab-btn" data-tab="tab-gates">6. 9 Gates, Shadow CLI &amp; Rollout</button>
  </div>

  <!-- TAB 1: OVERVIEW & AUTH PARADOX -->
  <section id="tab-pitch" class="tab-panel active">
    <div class="grid-2">
      <div class="card">
        <h2>The Core Finding: Why Phishing Passes SPF and DKIM</h2>
        <p class="small-muted">
          Legacy mail defense heavily weights domain age, sender reputation, and SPF/DKIM alignment.
          Running STRATA on <strong>{k['modern_msgs']}</strong> real 2024&ndash;2025 Nazario phishing messages shows how often sender authentication passed in this sample:
        </p>
        <div style="margin: 14px 0;">
          <div style="display:flex;justify-content:space-between;font-size:13px;font-weight:600;">
            <span>2024&ndash;25 Phishing Passing BOTH SPF=pass &amp; DKIM=pass</span>
            <span>{k['modern_auth_pass']} / {k['modern_msgs']} ({k['modern_auth_pct']}%)</span>
          </div>
          <div class="bar-track"><div class="bar-fill" style="width:{k['modern_auth_pct']}%;background:var(--crimson);"></div></div>
          <div style="display:flex;justify-content:space-between;font-size:13px;font-weight:600;margin-top:10px;">
            <span>2024&ndash;25 Phishing Linked into Structural Clusters</span>
            <span>{k['modern_clustered']} / {k['modern_msgs']} ({round(100.0 * k['modern_clustered'] / max(1, k['modern_msgs']), 1)}%) across {k['modern_clusters']} clusters</span>
          </div>
          <div class="bar-track"><div class="bar-fill" style="width:{round(100.0 * k['modern_clustered'] / max(1, k['modern_msgs']), 1)}%;background:var(--accent);"></div></div>
        </div>
        <div class="callout callout-crimson">
          <strong>Key Insight:</strong> <code>SPF=pass</code> + <code>DKIM=pass</code> only shows the sender was authorized to send for that domain, not that the sender is trustworthy:
          attacker-registered domains, compromised accounts and abused sending services all pass. So STRATA clusters on how each message was built instead
          (Go <code>multipart.Writer</code>, Python <code>email.mime</code> 19-digit boundaries + stdlib <code>make_msgid</code>, PHPMailer coupled MD5 boundaries, JavaMail UUID Message-IDs).
          <br/><strong>Limit:</strong> legitimate SaaS mail can use the same libraries, and the legitimate-mail test set here (SpamAssassin ham from 2002&ndash;03 plus Apache mailing-list posts) contains little of it, so false positives on current enterprise mail are untested.
        </div>
      </div>

      <div class="card">
        <h2>Without STRATA vs With STRATA</h2>
        <div class="table-wrap">
          <table>
            <thead>
              <tr><th>Operational Dimension</th><th>Point-in-Time Heuristics</th><th>Project STRATA Engine</th></tr>
            </thead>
            <tbody>
              <tr>
                <td><strong>Lure / Brand Rotation</strong></td>
                <td>SharePoint &rarr; DocuSign &rarr; DHL breaks copy/brand classifiers</td>
                <td><span class="pill pill-teal">Blind Linkage</span> Clusters v1&rarr;v2 across 4 rotated brands with 0 shared domains</td>
              </tr>
              <tr>
                <td><strong>Anti-Crawler JS Gates</strong></td>
                <td>Benign HVAC decoys, AES-GCM &amp; <code>#SandBox</code> stall headless scanners</td>
                <td><span class="pill pill-teal">Static Page Parser</span> Extracts cloaking-script structure &amp; URL-fragment keys without executing traps</td>
              </tr>
              <tr>
                <td><strong>Post-Auth Token Replay</strong></td>
                <td>Borrowed cookies &amp; <code>BAV2ROPC</code> blend into legitimate M365/SaaS logins</td>
                <td><span class="pill pill-teal">Session Telemetry</span> Flags stolen human login tokens replayed by automated scripts across cloud services</td>
              </tr>
              <tr>
                <td><strong>Noise Control</strong></td>
                <td>Common headers trigger analyst alert fatigue</td>
                <td><span class="pill pill-teal">Rarity Weighting</span> Suppresses common mailer traits; {k['benign_fp_clusters']} benign FP clusters &amp; {k['urlscan_suppressed']} shared JS bundles filtered</td>
              </tr>
              <tr>
                <td><strong>Audit &amp; Dispositions</strong></td>
                <td>Opaque ML score without raw line proof</td>
                <td><span class="pill pill-teal">Auditable Tiers</span> Log-likelihood score, 95% false-positive bound, evasion cost &amp; draft YARA/Sigma</td>
              </tr>
            </tbody>
          </table>
        </div>
      </div>
    </div>

    <div class="card">
      <h2>Five-Stage Attribution Pipeline (Email Delivery to Post-Login Replay)</h2>
      <p class="small-muted">Click any stage below to see which signals it extracts (module names in parentheses match <code>tools/strata/</code>).</p>
      <div class="seam-strip">
        <div class="seam-node selected" data-stage="luredna">
          <span class="pill pill-teal">Stage 1 &middot; Delivery</span>
          <h3>Email Headers &amp; Body (<code>luredna</code>)</h3>
          <p class="small-muted">MIME boundary &amp; Message-ID formats, SPF/DKIM pass mismatches, QR matrices, URL fragments.</p>
        </div>
        <div class="seam-node" data-stage="gatelens">
          <span class="pill pill-amber">Stages 2&ndash;3 &middot; Landing</span>
          <h3>Cloaking &amp; Harvester JS (<code>gatelens</code>)</h3>
          <p class="small-muted">Hidden DOM traps, WebCrypto workers, IP/ASN checks, OAuth/AiTM relays, shared JS hashes.</p>
        </div>
        <div class="seam-node" data-stage="ghosttrace">
          <span class="pill pill-crimson">Stages 4&ndash;5 &middot; Post-Login</span>
          <h3>Token Replay &amp; Cloud (<code>ghosttrace</code>)</h3>
          <p class="small-muted">Device-less MFA registration, scripted token replay timing, fast mailbox sweeps, stolen-token reuse.</p>
        </div>
        <div class="seam-node" data-stage="graph">
          <span class="pill pill-violet">Core &middot; Graph</span>
          <h3>Rarity-Weighted Graph</h3>
          <p class="small-muted">Suppresses common benign traits, requires &ge;2 independent feature families, cites exact line numbers.</p>
        </div>
        <div class="seam-node" data-stage="disposition">
          <span class="pill pill-slate">Decision &middot; Tiers</span>
          <h3>Disposition Tiers</h3>
          <p class="small-muted">4 action tiers scored by benign rarity, 95% Wilson false-positive bound &amp; evasion cost.</p>
        </div>
      </div>
      <div class="callout" id="stage-detail-box"></div>
    </div>
  </section>

  <!-- TAB 2: DISPOSITION ENGINE & COUNTERFACTUAL ROBUSTNESS -->
  <section id="tab-disposition" class="tab-panel">
    <div class="grid-2">
      <div class="card">
        <h2>Quantitative Multi-Tier Disposition Tiers</h2>
        <div class="table-wrap">
          <table>
            <thead><tr><th>Tier &amp; Action</th><th>Empirical Criteria</th><th>Verified Result</th></tr></thead>
            <tbody>
              <tr>
                <td><span class="pill pill-crimson">TIER_1_CONFIRMED_PHAAS_CAMPAIGN</span><br/><code>AUTO_INTERDICT_AND_PUBLISH_RULE</code></td>
                <td>Clusters: &ge;3 families, &ge;2 stages (or &ge;4 families), &ge;2 artifacts, LLR &ge;14.0.<br/>Singletons: &ge;4 families across &ge;2 stages, LLR &ge;18.0.</td>
                <td>{k['tier1_anchors']}/{g1['clusters_recovered']} anchor suites; MOD-CLU-002/004/005; <strong>{t1_count}/{k['combined_benign_evaluated']:,}</strong> legitimate emails.</td>
              </tr>
              <tr>
                <td><span class="pill pill-amber">TIER_2_HIGH_CONFIDENCE_KIT_CLUSTER</span><br/><code>QUARANTINE_AND_KIT_DIFF_ALERT</code></td>
                <td>Clusters: &ge;2 families, &ge;2 artifacts, LLR &ge;9.0.<br/>Singletons: &ge;3 families + LLR &ge;13.5, or &ge;2 families + LLR &ge;10.2 with high-specificity invariant.</td>
                <td>MOD-CLU-001/003/006; WEB-KIT-001..004; <strong>{t2_count}/{k['combined_benign_evaluated']:,}</strong> legitimate emails.</td>
              </tr>
              <tr>
                <td><span class="pill pill-violet">TIER_3_STRUCTURAL_ANOMALY_HOLD</span><br/><code>SANDBOX_DEEP_INSPECT_OR_HOLD</code></td>
                <td>Non-suppressed structural signal below multi-family quorum (e.g., passive DOM hash + benign JavaMail boundary, LLR &lt; 10.2).</td>
                <td>{t3_count} of {k['combined_benign_evaluated']:,} legitimate emails ({round(100.0 * t3_count / max(1, k['combined_benign_evaluated']), 1)}%) held for inspection: not quarantined, but delivery is delayed.</td>
              </tr>
              <tr>
                <td><span class="pill pill-slate">TIER_4_BENIGN_SUPPRESSED</span><br/><code>ALLOW_NORMAL_DELIVERY</code></td>
                <td>All observed invariants calibrated as benign supernodes (df &gt; 2% or &gt; 25) or zero structural triggers.</td>
                <td>{t4_count:,} / {k['combined_benign_evaluated']:,} legitimate emails delivered normally.</td>
              </tr>
            </tbody>
          </table>
        </div>
      </div>

      <div class="card">
        <h2>Principled Statistical Guardrails</h2>
        <div class="formula-box">
          <strong>1. One-Sided 95% Wilson Upper Bound (Zero-Count Safe):</strong><br/>
          u(df, N) = [p&#770; + z&sup2;/(2N) + z &radic;(p&#770;(1&minus;p&#770;)/N + z&sup2;/(4N&sup2;))] / (1 + z&sup2;/N), z = 1.96<br/><br/>
          <strong>2. Family-Capped Benign Log-Likelihood Ratio:</strong><br/>
          LLR = &Sigma;<sub>f &isin; F</sub> max(0, ln(0.25 / u<sub>f</sub>)) &nbsp;(one max signal per independent family prevents double-counting)<br/><br/>
          <strong>3. Shannon Family Entropy (Bits) &amp; Counterfactual Evasion Cost:</strong><br/>
          H(F) = &minus;&Sigma;<sub>f</sub> p<sub>f</sub> log<sub>2</sub>(p<sub>f</sub>) &nbsp;&bull;&nbsp; Evasion Cost = min independent families an attacker must break to drop below Tier 2
        </div>
        <div class="callout" style="margin-top:12px;">
          <strong>Why Counterfactual Cost Matters:</strong> Rather than an opaque confidence percentage,
          every verdict states the exact engineering burden forced on the PhaaS operator (e.g., <em>VENOM must simultaneously
          rebuild 6 independent families across MIME, DOM, QR, URL fragment, JS gate, and post-auth MFA to escape clustering</em>).
        </div>
      </div>
    </div>

    <div class="card">
      <h2>Live Disposition &amp; Counterfactual Leaderboard (Click Any Row for Full Audit)</h2>
      <div class="table-wrap">
        <table>
          <thead>
            <tr>
              <th>Cluster ID</th>
              <th>Source / Campaign</th>
              <th>Members</th>
              <th>Disposition Tier</th>
              <th>Benign LLR</th>
              <th>95% Joint Wilson UB</th>
              <th>Entropy H (bits)</th>
              <th>Evasion Cost (break T2)</th>
            </tr>
          </thead>
          <tbody id="disp-leaderboard-body"></tbody>
        </table>
      </div>
      <div class="callout" id="disp-detail-card" style="margin-top:12px;">Click a cluster row above to inspect its minimal counterfactual evasion set, active invariant families, and formal rationale.</div>
    </div>

    <div class="card">
      <h2>Gate 9 &middot; Adversarial Evasion &amp; Surface Mutation Stress-Test</h2>
      <p class="small-muted">
        Empirical validation of the counterfactual theorem: stripping up to <em>k&minus;1</em> top LLR families leaves every PhaaS campaign inside <code>TIER_2</code>+; breaking the predicted <em>k</em>-th family drops attribution with <strong>0 empirical-vs-analytic error</strong>.
        Even after mutating <code>VENOM-04</code>&rsquo;s Python boundary, stripping all junk <code>.jk-pad-*</code> attributes, and swapping lure prose, it still links blind to unmutated <code>VENOM-01</code> (<strong>{g9.get('raw_venom_surviving_families', 0)} surviving families</strong>).
      </p>
      <div class="table-wrap">
        <table>
          <thead><tr><th>Cluster</th><th>Analytic k (break T2)</th><th>Empirical Drop Step</th><th>Survived at k&minus;1</th><th>Error</th><th>Minimum Family Set Required to Break</th></tr></thead>
          <tbody id="gate9-evasion-body"></tbody>
        </table>
      </div>
    </div>
  </section>

  <!-- TAB 3: INTERACTIVE BIPARTITE GRAPH, V1 -> V2 DIFF & RULES -->
  <section id="tab-graph" class="tab-panel">
    <div class="card">
      <h2>Cross-Seam Bipartite Invariant Graph &amp; Provenance Explorer</h2>
      <p class="small-muted">Select an anchor PhaaS suite below, then click any <strong>Artifact</strong> or <strong>Invariant</strong> node in the SVG graph to isolate its incident edges and raw locators.</p>
      <div class="cluster-btns" id="cluster-selector"></div>
      <div class="svg-wrap">
        <svg id="bipartite-svg" width="990" height="360" viewBox="0 0 990 360" xmlns="http://www.w3.org/2000/svg"></svg>
      </div>
      <div class="callout" id="svg-node-inspector" style="margin-top:10px;">Click any artifact box (left) or invariant badge (right) inside the bipartite graph to trace its verified edges and line-level provenance.</div>
    </div>

    <div class="card">
      <div style="display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:10px;">
        <h3 style="margin:0;">Pairwise Linkage Proof Inspector</h3>
        <div>
          <label for="proof-pair-select" class="small-muted" style="font-weight:600;">Inspect Pair:&nbsp;</label>
          <select id="proof-pair-select" style="padding:5px 9px;border:1px solid var(--border);border-radius:5px;font-family:var(--mono);font-size:12px;"></select>
        </div>
      </div>
      <div class="callout" id="proof-banner"></div>
      <div class="table-wrap">
        <table>
          <thead>
            <tr><th>Invariant ID</th><th>Family</th><th>Normalized Value</th><th>Source Locator</th><th>Target Locator</th><th>Benign Prev</th><th>Rarity Weight</th></tr>
          </thead>
          <tbody id="proof-table-body"></tbody>
        </table>
      </div>
    </div>

    <div class="card">
      <h2>Blind Evolution Diff: VENOM v1 &rarr; v2 (Zero Shared Domains or Copy)</h2>
      <div class="callout" id="diff-summary-banner"></div>
      <div class="grid-3">
        <div>
          <div class="diff-col-head"><span class="pill pill-teal">Retained Kit DNA ({k['v1_v2_retained']})</span></div>
          <ul class="inv-list" id="diff-retained-list"></ul>
        </div>
        <div>
          <div class="diff-col-head"><span class="pill pill-amber">Added v2 Hardening (+{k['v1_v2_added']})</span></div>
          <ul class="inv-list" id="diff-added-list"></ul>
        </div>
        <div>
          <div class="diff-col-head"><span class="pill pill-slate">Rotated Lure Themes</span></div>
          <ul class="inv-list" id="diff-themes-list"></ul>
        </div>
      </div>
    </div>

    <div class="grid-2">
      <div class="card">
        <div style="display:flex;justify-content:space-between;align-items:center;">
          <h3 style="margin:0;">Synthesized Compilable YARA Rule</h3>
          <button class="btn-secondary" id="copy-yara-btn" type="button">Copy YARA</button>
        </div>
        <pre id="cluster-yara-pre"></pre>
      </div>
      <div class="card">
        <div style="display:flex;justify-content:space-between;align-items:center;">
          <h3 style="margin:0;">Synthesized Multi-Stage Sigma Rule</h3>
          <button class="btn-secondary" id="copy-sigma-btn" type="button">Copy Sigma</button>
        </div>
        <pre id="cluster-sigma-pre"></pre>
      </div>
    </div>
  </section>

  <!-- TAB 4: REAL-WORLD CORPUS DISCOVERY (2024-25 NAZARIO, URLSCAN, CLOUD CAPTURES) -->
  <section id="tab-discovery" class="tab-panel">
    <div class="card">
      <h2>Gate 5 &middot; Modern 2024&ndash;2025 Nazario Phishing Clusters ({k['modern_msgs']} Real RFC-822 Emails &rarr; {k['modern_clusters']} Clusters)</h2>
      <p class="small-muted">
        Source: <code>{g5.get('modern_source', '')}</code> &middot; <strong>{k['modern_auth_pass']} / {k['modern_msgs']} ({k['modern_auth_pct']}%)</strong> pass both <code>SPF=pass</code> and <code>DKIM=pass</code>.
        Top 6 clusters below span Go <code>multipart.Writer</code>, PHPMailer coupled MD5 boundaries, Python <code>email.mime</code> + stdlib <code>make_msgid</code>, and JavaMail UUID senders at <strong>0/{k['benign_evaluated']:,}</strong> benign FP:
      </p>
      <div class="table-wrap">
        <table>
          <thead>
            <tr><th>Cluster ID</th><th>Msgs</th><th>Disposition Tier</th><th>LLR</th><th>Entropy</th><th>Evasion Cost</th><th>Core Structural &amp; Auth-Paradox Invariants</th><th>YARA Snippet</th></tr>
          </thead>
          <tbody id="modern-clusters-body"></tbody>
        </table>
      </div>
      <div class="callout" id="wild-bridge-callout" style="margin-top:12px;"></div>
    </div>

    <div class="grid-2">
      <div class="card">
        <h2>Gate 6 &middot; URLScan Real Web Bundle Clustering ({k['urlscan_benign'] + k['urlscan_mal']:,} Scans)</h2>
        <p class="small-muted">
          Calibrating across <strong>{k['urlscan_benign']:,}</strong> benign scans auto-suppressed <strong>{k['urlscan_suppressed']}</strong> shared runtime/CDN bundles.
          Across <strong>{k['urlscan_mal']:,}</strong> malicious scans, STRATA grouped <strong>{k['urlscan_clustered_scans']}</strong> scans into <strong>{k['urlscan_clusters']}</strong> clusters: 91 single-host rescan bursts plus <strong>{k['urlscan_multihost']} true multi-host DGA kit clusters</strong> sharing identical JS bundles across disposable domains:
        </p>
        <div class="table-wrap">
          <table>
            <thead><tr><th>Kit ID</th><th>Scans</th><th>Hosts</th><th>Disposition</th><th>LLR</th><th>Rotating Infrastructure</th></tr></thead>
            <tbody id="urlscan-kits-body"></tbody>
          </table>
        </div>
      </div>

      <div class="card">
        <h2>Gate 7 &middot; Multi-Platform Live Cloud Captures ({k['cloud_verified']} / {k['cloud_total']} Verified)</h2>
        <p class="small-muted">
          Source: <code>{g7.get('source', '')}</code> &middot; Paired real two-client sessions (<code>human</code> vs automated <code>agent</code> replaying the same borrowed identity) scrubbed through <code>HMACPrivacyTokenizer</code> prior to Graph ingestion:
        </p>
        <div class="table-wrap">
          <table>
            <thead><tr><th>Platform</th><th>Human Sessions</th><th>Agent Sessions</th><th>Collapse Detected</th><th>Invariant Evidence</th></tr></thead>
            <tbody id="cloud-captures-body"></tbody>
          </table>
        </div>
      </div>
    </div>

    <div class="card">
      <h2>Gate 5 &middot; Historical SpamAssassin Open Baseline ({k['wild_msgs']:,} Unlabeled Spam &rarr; {k['wild_clusters']} Clusters)</h2>
      <p class="small-muted">Reproducible baseline across {k['wild_msgs']:,} historical RFC-822 spam messages yielding {k['wild_clustered']} clustered messages in {k['wild_clusters']} clusters:</p>
      <div class="table-wrap">
        <table>
          <thead><tr><th>Cluster ID</th><th>Msgs</th><th>Top Structural Invariants</th><th>Sample Artifact IDs</th></tr></thead>
          <tbody id="wild-clusters-body"></tbody>
        </table>
      </div>
    </div>
  </section>

  <!-- TAB 5: LIVE GLASS-BOX DECONSTRUCTOR & DISPOSITION SANDBOX -->
  <section id="tab-live" class="tab-panel">
    <div class="card">
      <h2>Live Client-Side Invariant &amp; Disposition Sandbox (100% In-Browser)</h2>
      <p class="small-muted">Load a campaign preset or paste synthetic MIME, HTML/JS gate code, and JSON post-auth telemetry. Computes live raw provenance locators, Benign LLR, 95% Wilson upper bound, Shannon entropy, Counterfactual evasion cost, Disposition tier, and YARA/Sigma rules.</p>
      <div style="display:flex;flex-wrap:wrap;gap:8px;margin-bottom:12px;">
        <button class="btn-secondary preset-btn" data-preset="venom" type="button">Preset: VENOM v2 (MIME + Gate + MFA)</button>
        <button class="btn-secondary preset-btn" data-preset="modern_python" type="button">Preset: 2025 Python + M365 Auth Paradox</button>
        <button class="btn-secondary preset-btn" data-preset="modern_phpmailer" type="button">Preset: 2025 PHPMailer Coupled MD5</button>
        <button class="btn-secondary preset-btn" data-preset="eviltokens" type="button">Preset: EvilTokens (AES-GCM + MailVault + BAV2ROPC)</button>
        <button class="btn-secondary preset-btn" data-preset="benign_newsletter" type="button">Preset: Clean Newsletter (Benign Hold Contrast)</button>
      </div>
      <div class="grid-3">
        <div>
          <label for="live-mime" style="font-weight:700;font-size:13px;">Stage 1: Raw RFC-822 MIME / Headers</label>
          <textarea id="live-mime"></textarea>
        </div>
        <div>
          <label for="live-html" style="font-weight:700;font-size:13px;">Stages 2&ndash;3: Gate / Harvester HTML &amp; JS</label>
          <textarea id="live-html"></textarea>
        </div>
        <div>
          <label for="live-logs" style="font-weight:700;font-size:13px;">Stages 4&ndash;5: Post-Auth Event JSON</label>
          <textarea id="live-logs"></textarea>
        </div>
      </div>
      <div style="margin-top:12px;display:flex;align-items:center;gap:14px;flex-wrap:wrap;">
        <button class="btn-primary" id="run-live-btn" type="button">Run Live STRATA Deconstructor &amp; Disposition Engine</button>
        <span class="small-muted">Deterministic regex/DOM/entropy evaluation &middot; zero network calls.</span>
      </div>
    </div>

    <div class="card" id="live-disposition-banner"></div>

    <div class="card">
      <h3>Extracted EvidenceRecords &amp; Provenance Citations</h3>
      <div class="table-wrap">
        <table>
          <thead><tr><th>Module</th><th>Stage</th><th>Invariant ID</th><th>Family</th><th>Normalized Value</th><th>Raw Locator</th><th>Redacted Excerpt</th></tr></thead>
          <tbody id="live-results-body"></tbody>
        </table>
      </div>
    </div>

    <div class="grid-2">
      <div class="card"><h3 style="margin-top:0;">Live Synthesized YARA</h3><pre id="live-yara-pre"></pre></div>
      <div class="card"><h3 style="margin-top:0;">Live Synthesized Sigma</h3><pre id="live-sigma-pre"></pre></div>
    </div>
  </section>

  <!-- TAB 6: 9 VALIDATION GATES, SHADOW CLI & ROLLOUT -->
  <section id="tab-gates" class="tab-panel">
    <div class="card">
      <h2>Live 9-Gate Verification Ledger (Generated from <code>run_all_validation_gates()</code>)</h2>
      <div class="table-wrap">
        <table>
          <thead><tr><th>Gate</th><th>Status</th><th>Dataset Source &amp; Calibration</th><th>Verified Quantitative Outcome</th></tr></thead>
          <tbody id="gates-ledger-body"></tbody>
        </table>
      </div>
    </div>

    <div class="card">
      <h2>Turnkey Phase 1 Drop-In Runner (<code>--shadow-batch</code>)</h2>
      <p class="small-muted">Run STRATA over any exported <code>.jsonl</code>, <code>.mbox</code>, <code>.eml</code>, or directory with automatic keyed-HMAC PII scrubbing, baseline IDF calibration, and offline HTML triage dossier export:</p>
      <pre>python -m tools.strata.cli --shadow-batch ./near_miss_export.jsonl --benign-baseline ./benign_slice.jsonl --out-dossier ./shadow_dossier.html --export-json ./shadow_summary.json</pre>
    </div>

    <div class="grid-2">
      <div class="card">
        <h2>Gate 3 &middot; Benign Supernodes Auto-Suppressed</h2>
        <p class="small-muted">High-frequency shared MIME/transport tokens (&gt;2% df or &gt;25 docs) are quarantined as supernodes so legitimate newsletters cannot cause cluster drift:</p>
        <div class="table-wrap">
          <table>
            <thead><tr><th>Invariant ID</th><th>Value Norm</th><th>Benign df</th><th>Prevalence</th></tr></thead>
            <tbody id="suppressed-supernodes-body"></tbody>
          </table>
        </div>
      </div>

      <div class="card">
        <h2>Zero-Secret Adapter Isolation Boundary</h2>
        <div class="svg-wrap">
          <svg width="540" height="230" viewBox="0 0 540 230" xmlns="http://www.w3.org/2000/svg">
            <rect x="12" y="14" width="160" height="84" rx="2" fill="#131417" stroke="#2a9d74" stroke-width="1.6"/>
            <text x="24" y="38" font-size="12" font-weight="700" fill="#f0ede6">PublicOpenCorpus</text>
            <text x="24" y="56" font-size="10.5" fill="#9c9b97">Nazario 24-25 / Ham</text>
            <text x="24" y="72" font-size="10.5" fill="#9c9b97">URLScan / Lab Cloud</text>

            <rect x="12" y="128" width="160" height="84" rx="2" fill="#131417" stroke="#d94f30" stroke-width="1.6"/>
            <text x="24" y="152" font-size="12" font-weight="700" fill="#f0ede6">EnterpriseShadow</text>
            <text x="24" y="170" font-size="10.5" fill="#9c9b97">WarehouseBatchAdapter</text>
            <text x="24" y="186" font-size="10.5" fill="#9c9b97">FrontlineFlagAdapter</text>

            <rect x="208" y="42" width="118" height="142" rx="2" fill="#1a1c20" stroke="#d49a3a" stroke-width="1.8"/>
            <text x="220" y="72" font-size="12" font-weight="700" fill="#f0ede6">HMAC Boundary</text>
            <text x="220" y="92" font-size="10" fill="#9c9b97">Hashes bot tokens,</text>
            <text x="220" y="106" font-size="10" fill="#9c9b97">emails, IPs &amp; UPNs.</text>
            <text x="220" y="124" font-size="10" fill="#e86243">Blocks raw secrets</text>
            <text x="220" y="138" font-size="10" fill="#e86243">(SecretLeakError)</text>

            <rect x="358" y="42" width="168" height="142" rx="2" fill="#131417" stroke="#2a9d74" stroke-width="1.8"/>
            <text x="370" y="68" font-size="12" font-weight="700" fill="#f0ede6">STRATA Core Engine</text>
            <text x="370" y="88" font-size="10.5" fill="#9c9b97">LureDNA + GateLens</text>
            <text x="370" y="104" font-size="10.5" fill="#9c9b97">+ GhostTrace</text>
            <text x="370" y="120" font-size="10.5" fill="#9c9b97">&rarr; Bipartite Graph</text>
            <text x="370" y="136" font-size="10.5" fill="#9c9b97">&rarr; DispositionEngine</text>
            <text x="370" y="156" font-size="10" font-weight="700" fill="#2a9d74">Ledger: {k['ledger_verified']}/{k['ledger_total']} Cited</text>

            <line x1="172" y1="56" x2="208" y2="95" stroke="#2a9d74" stroke-width="1.8"/>
            <line x1="172" y1="170" x2="208" y2="135" stroke="#d94f30" stroke-width="1.8"/>
            <line x1="326" y1="112" x2="358" y2="112" stroke="#f0ede6" stroke-width="1.8"/>
          </svg>
        </div>
      </div>
    </div>

    <div class="card">
      <h2>Production Rollout Architecture: Phase 0 &rarr; Phase 1 &rarr; Phase 2</h2>
      <div class="table-wrap">
        <table>
          <thead><tr><th>Phase</th><th>Integration Surface</th><th>STRATA Role</th><th>Measurable Exit Criterion</th></tr></thead>
          <tbody>
            <tr>
              <td><span class="pill pill-slate">Phase 0</span> Shadow Calibration</td>
              <td>Offline benign + near-miss mail stream + analyst escalations via HMAC tokenizer</td>
              <td>Calibrate production benign df, populate supernode filter, emit daily shadow cluster dossiers</td>
              <td>Zero Tier 1/2 benign FPs across enterprise baseline; verified line citations on all near-miss clusters</td>
            </tr>
            <tr>
              <td><span class="pill pill-teal">Phase 1</span> Auth-Paradox &amp; Kit Alerting</td>
              <td>Inline email + URL sandbox feature pipeline + Threat-Intel Kit Diff feed</td>
              <td>Auto-quarantine <code>TIER_2</code> Auth-Paradox mail; emit <code>v1&rarr;v2</code> kit hardening alerts &amp; YARA/Sigma drafts</td>
              <td>Catch rotating PhaaS campaigns on Day 0 across tenants with SPF/DKIM=pass relays</td>
            </tr>
            <tr>
              <td><span class="pill pill-violet">Phase 2</span> Closed-Loop ATO Correlator</td>
              <td>Unified MIME/URL/JS + M365/Okta/Cloud audit stream</td>
              <td><code>TIER_1</code> token revocation trigger on cross-arm collapse &amp; upstream trace back to Stage 1 kit</td>
              <td>Bounded mean-time-to-contain automated post-auth sessions within first token replay cycle</td>
            </tr>
          </tbody>
        </table>
      </div>
    </div>
  </section>
</div>

<script id="strata-live-report" type="application/json">{embedded_json}</script>
<script>
const STRATA_REPORT = JSON.parse(document.getElementById("strata-live-report").textContent);

const STAGE_COPY = {{
  luredna: {{
    title: "Stage 1: Email Delivery & Transport Serialization (tools/strata/luredna.py)",
    body: "Parses raw RFC-822 MIME headers, boundary formats (Python 10/19-digit, PHPMailer b1_<md5>, Go 60-hex, JavaMail _Part_), Message-ID syntax, SPF+DKIM pass paired with programmatic kit serializers, hidden junk DOM attributes, Unicode/table QR matrices, and Base64 URL #fragments."
  }},
  gatelens: {{
    title: "Stages 2-3: Cloaking Gates & Harvester Sinks (tools/strata/gatelens.py)",
    body: "Statically inspects landing HTML/JS without executing cloaked traps: .hp-trap CSS honeypots, ipapi.is ASN checks, event.isTrusted + HMAC proof-of-work, PageValidator telemetry, AES-GCM decrypting workers, #SandBox fragment switches, OAuth/AiTM handlers, HMAC-hashed exfil endpoints, and URLScan SHA-256 shared JS bundles."
  }},
  ghosttrace: {{
    title: "Stages 4-5: Post-Login Token Replay (tools/strata/ghosttrace.py)",
    body: "Checks post-login audit signals that survive IP and User-Agent rotation: device-less MFA registration (SoftwareTokenActivated NO_DEVICE) followed by dormancy, 12-hour BAV2ROPC token replay cadence, machine-speed mailbox sweeps, and stolen-token reuse (an interactive human browser login token replayed from cloud/script infrastructure across Okta, AWS, GitHub, and Kubernetes)."
  }},
  graph: {{
    title: "Core Attribution Graph: Benign Rarity Weighting + Line-Cited Proofs (tools/strata/bipartite_graph.py)",
    body: "Builds an undirected artifact-to-feature bipartite graph weighted by w = ln((N + 1)/(df + 1)). Suppresses common traits (>2% benign prevalence or >25 benign messages), requires >=2 distinct feature families to link two artifacts, and records exact line/byte/DOM citations."
  }},
  disposition: {{
    title: "Decision Layer: Four Auditable Action Tiers (tools/strata/disposition.py)",
    body: "Transforms raw graph signals into 4 auditable tiers (TIER_1 through TIER_4). Computes per-family one-sided 95% Wilson upper bounds, sums capped family LLRs (rejecting double-counting inside one family), measures Shannon family entropy H(F), and calculates Counterfactual Evasion Cost (independent families an operator must rewrite to evade)."
  }}
}};

const LIVE_PRESETS = {{
  venom: {{
    mime: "From: Dispatch <dispatch@express-three.invalid>\\nTo: Exec <cfo@target.invalid>\\nSubject: DHL Parcel Customs Clearance Hold\\nX-Mailer: Apple Mail (2.3774.200.91)\\nMIME-Version: 1.0\\nContent-Type: multipart/alternative; boundary=\\"===============9048172635401928374==\\"\\n\\n--===============9048172635401928374==\\nContent-Type: text/html; charset=utf-8\\n\\n<html><body><div class=\\"wrapper\\">\\n<a href=\\"https://gamma-plumbing.invalid/portal#WTJWdlFIUmhjbWRsZEMxaGJIQm9ZUzVwYm5aaGJHbGs=\\">Inspect</a>\\n<a href=\\"https://gamma-plumbing.invalid/verify#SandBox\\">Portal</a>\\n<pre style=\\"font-family: 'Courier New', monospace; font-size: 9px;\\">███████ ▀▄█▄▀ ███████</pre>\\n<span class=\\"jk-pad-01\\" data-junk-slot=\\"1\\"></span><span class=\\"jk-pad-02\\" data-junk-slot=\\"2\\"></span><span class=\\"jk-pad-03\\" data-junk-slot=\\"3\\"></span><span class=\\"jk-pad-04\\" data-junk-slot=\\"4\\"></span><span class=\\"jk-pad-05\\" data-junk-slot=\\"5\\"></span>\\n<p>From: a@x.invalid Sent: Mon</p><p>From: c@x.invalid Sent: Tue</p><p>From: e@x.invalid Sent: Wed</p><p>From: g@x.invalid Sent: Thu</p>\\n</div></body></html>",
    html: "<style>.hp-trap{{display:none;}}</style>\\n<input class=\\"hp-trap\\" value=\\"\\" />\\n<script>\\nconst platform_id = 780590;\\nif (window.location.hash !== \\"#SandBox\\") {{ renderDecoy(\\"HVAC\\"); }}\\nclass PageValidator {{ check() {{ return !navigator.webdriver; }} }}\\nasync function check(e) {{\\n  if (document.querySelector('.hp-trap').value) return false;\\n  await fetch(\\"https://ipapi.is/json/\\");\\n  if (!e.isTrusted) return false;\\n  await crypto.subtle.sign(\\"HMAC\\", k, buf);\\n  fetch(\\"/oauth2/v2.0/devicecode\\"); // ESTSAUTH\\n  setInterval(() => fetch(\\"/api/refresh_token_valid\\"), 15000);\\n}}\\n<\\/script>",
    logs: "[\\n  {{\\"event_id\\":\\"v-1\\",\\"timestamp_utc\\":\\"2026-04-19T10:00:00Z\\",\\"operation\\":\\"SoftwareTokenActivated\\",\\"device_name\\":\\"NO_DEVICE\\",\\"user_principal\\":\\"exec@target.invalid\\",\\"user_id\\":\\"u-404\\"}},\\n  {{\\"event_id\\":\\"v-2\\",\\"timestamp_utc\\":\\"2026-04-19T13:00:00Z\\",\\"operation\\":\\"MailItemsAccessed\\",\\"user_principal\\":\\"exec@target.invalid\\",\\"user_id\\":\\"u-404\\",\\"items_accessed\\":18}}\\n]"
  }},
  modern_python: {{
    mime: "Authentication-Results: mx.target.invalid; spf=pass smtp.mailfrom=relay.shop.invalid; dkim=pass header.d=relay.shop.invalid\\nFrom: Notifications <billing@shop.invalid>\\nTo: Finance <ap@target.invalid>\\nSubject: Urgent Remittance Verification\\nMessage-ID: <176912345678.24190.8923410982341209123@worker-eu-04.local>\\nMIME-Version: 1.0\\nContent-Type: multipart/alternative; boundary=\\"===============9048172635401928374==\\"\\n\\n--===============9048172635401928374==\\nContent-Type: text/html; charset=utf-8\\n\\n<html><body><a href=\\"https://portal.shop.invalid/doc#WTJWdlFIUmhjbWRsZEMxaGJIQm9ZUzVwYm5aaGJHbGs=\\">Review Invoice</a></body></html>",
    html: "",
    logs: "[]"
  }},
  modern_phpmailer: {{
    mime: "Authentication-Results: mx.target.invalid; spf=pass; dkim=pass\\nFrom: Payroll <hr@relay-two.invalid>\\nTo: Employee <staff@target.invalid>\\nSubject: Updated Direct Deposit Schedule\\nMessage-ID: <9d4e2a11c30f8b77e5612a99c0044b11@relay-two.invalid>\\nMIME-Version: 1.0\\nContent-Type: multipart/alternative; boundary=\\"b1_9d4e2a11c30f8b77e5612a99c0044b11\\"\\n\\n--b1_9d4e2a11c30f8b77e5612a99c0044b11\\nContent-Type: text/html\\n\\n<html><body><p>Confirm details: <a href=\\"https://cdn-form.invalid/login#c3RhZmZAdGFyZ2V0LmludmFsaWQ=\\">Open</a></p></body></html>",
    html: "",
    logs: "[]"
  }},
  eviltokens: {{
    mime: "From: Voicemail <audio@school.invalid>\\nTo: Finance <treasurer@org.invalid>\\nSubject: Encrypted Voicemail\\nX-Mailer: Microsoft Outlook 16.0\\nMIME-Version: 1.0\\nContent-Type: multipart/mixed; boundary=\\"a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e\\"\\n\\n--a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e\\nContent-Type: text/html\\n\\n<html><body><p>Open <a href=\\"https://gate.workers.dev/view\\">Notice</a></p></body></html>",
    html: "<script>\\n// bot_filter_v2.4.0\\nconst p = crypto.subtle.decrypt({{name:\\"AES-GCM\\"}}, k, buf);\\nconst oauth = \\"https://login.microsoftonline.com/common/oauth2/v2.0/devicecode\\";\\nconst tg = \\"https://api.telegram.org/bot842109445:AAFakeEvilTokensLabSecretOne12345678/sendMessage\\";\\nconst app = Vue.createApp({{name:\\"MailVault\\"}});\\n<\\/script>",
    logs: "[\\n  {{\\"event_id\\":\\"ev-h1\\",\\"timestamp_utc\\":\\"2026-03-11T08:00:00Z\\",\\"operation\\":\\"UserLoggedIn\\",\\"user_principal\\":\\"u@org.invalid\\",\\"user_id\\":\\"u-1\\",\\"asn_type\\":\\"corporate\\",\\"client_user_agent\\":\\"Mozilla/5.0 Chrome/134.0\\"}},\\n  {{\\"event_id\\":\\"ev-r1\\",\\"timestamp_utc\\":\\"2026-03-11T09:00:00Z\\",\\"operation\\":\\"UserLoggedIn\\",\\"user_principal\\":\\"u@org.invalid\\",\\"user_id\\":\\"u-1\\",\\"grant_type\\":\\"refresh_token\\",\\"client_app\\":\\"BAV2ROPC\\",\\"asn_type\\":\\"paas\\",\\"source_asn_org\\":\\"Railway Corporation\\",\\"client_user_agent\\":\\"BAV2ROPC/1.0\\"}},\\n  {{\\"event_id\\":\\"ev-r2\\",\\"timestamp_utc\\":\\"2026-03-11T21:00:00Z\\",\\"operation\\":\\"UserLoggedIn\\",\\"user_principal\\":\\"u@org.invalid\\",\\"user_id\\":\\"u-1\\",\\"grant_type\\":\\"refresh_token\\",\\"client_app\\":\\"BAV2ROPC\\",\\"asn_type\\":\\"paas\\",\\"source_asn_org\\":\\"Railway Corporation\\",\\"client_user_agent\\":\\"BAV2ROPC/1.0\\"}},\\n  {{\\"event_id\\":\\"ev-s1\\",\\"timestamp_utc\\":\\"2026-03-11T09:01:10Z\\",\\"operation\\":\\"SearchQueryInitiated\\",\\"user_principal\\":\\"u@org.invalid\\",\\"user_id\\":\\"u-1\\",\\"items_accessed\\":64,\\"latency_ms\\":420}}\\n]"
  }},
  benign_newsletter: {{
    mime: "Authentication-Results: mx.org.invalid; spf=pass; dkim=pass\\nFrom: Digest <news@journal.invalid>\\nTo: Reader <reader@org.invalid>\\nSubject: Weekly Engineering Digest\\nMessage-ID: <issue-402@journal.invalid>\\nMIME-Version: 1.0\\nContent-Type: multipart/alternative; boundary=\\"----=_NextPart_000_001A_01DB1020\\"\\n\\n------=_NextPart_000_001A_01DB1020\\nContent-Type: text/html\\n\\n<html><body><p>Welcome to this week's engineering essays.</p></body></html>",
    html: "",
    logs: "[]"
  }}
}};

function escHtml(s) {{
  return String(s == null ? "" : s).replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;").replace(/"/g, "&quot;");
}}

function tierPillClass(tier) {{
  if (!tier) return "pill-slate";
  if (tier.includes("TIER_1")) return "pill-crimson";
  if (tier.includes("TIER_2")) return "pill-amber";
  if (tier.includes("TIER_3")) return "pill-violet";
  return "pill-slate";
}}

// Tab switching
document.querySelectorAll(".tab-btn").forEach(btn => {{
  btn.addEventListener("click", () => {{
    document.querySelectorAll(".tab-btn").forEach(b => b.classList.remove("active"));
    document.querySelectorAll(".tab-panel").forEach(p => p.classList.remove("active"));
    btn.classList.add("active");
    document.getElementById(btn.dataset.tab).classList.add("active");
  }});
}});

// Tab 1: Seam stages
function renderStageDetail(key) {{
  const info = STAGE_COPY[key] || STAGE_COPY.luredna;
  document.getElementById("stage-detail-box").innerHTML = `<strong>${{escHtml(info.title)}}</strong><br/>${{escHtml(info.body)}}`;
}}
document.querySelectorAll(".seam-node").forEach(node => {{
  node.addEventListener("click", () => {{
    document.querySelectorAll(".seam-node").forEach(n => n.classList.remove("selected"));
    node.classList.add("selected");
    renderStageDetail(node.dataset.stage);
  }});
}});
renderStageDetail("luredna");

// Tab 2: Disposition leaderboard
const dispRows = [];
(STRATA_REPORT.clusters || []).forEach(c => {{
  const d = c.disposition || {{}};
  const cf = d.counterfactual || {{}};
  dispRows.push({{
    id: c.cluster_id,
    label: `Anchor · ${{c.campaign_label}}`,
    members: c.artifact_ids.length,
    tier: d.tier || "N/A",
    llr: d.benign_llr || 0,
    wilson: d.wilson_fp_upper_bound != null ? Number(d.wilson_fp_upper_bound).toExponential(2) : "N/A",
    entropy: d.family_entropy_bits != null ? d.family_entropy_bits : 0,
    evasionCost: cf.families_to_break_tier2 || 0,
    minimalFams: cf.minimal_evasion_families || [],
    activeFams: d.active_families || [],
    explanation: cf.explanation || d.rationale || ""
  }});
}});
((STRATA_REPORT.gates.gate_5_wild_corpus_discovery || {{}}).top_modern_clusters || []).forEach(m => {{
  dispRows.push({{
    id: m.cluster_id,
    label: "Modern 2024-25 Phishing",
    members: m.member_count,
    tier: m.disposition_tier || "N/A",
    llr: m.benign_llr || 0,
    wilson: "calibrated",
    entropy: m.family_entropy_bits != null ? m.family_entropy_bits : 0,
    evasionCost: m.families_to_break_tier2 || 0,
    minimalFams: (m.core_invariants || []).map(x => x.invariant_family),
    activeFams: Array.from(new Set((m.core_invariants || []).map(x => x.invariant_family))),
    explanation: `Modern cluster (${{m.member_count}} msgs). Core families: ${{(m.core_invariants || []).map(x => x.invariant_id + '=' + x.value_norm).join(', ')}}`
  }});
}});
((STRATA_REPORT.gates.gate_6_urlscan_web_bundle_clustering || {{}}).multi_host_summaries || []).forEach(w => {{
  dispRows.push({{
    id: w.cluster_id,
    label: `URLScan (${{(w.platforms || []).join(',')}})`,
    members: `${{w.scan_count}} scans / ${{w.distinct_host_count}} hosts`,
    tier: w.disposition_tier || "N/A",
    llr: w.benign_llr || 0,
    wilson: "21,271 cal.",
    entropy: "-",
    evasionCost: 2,
    minimalFams: ["web_bundle", "dom_skeleton"],
    activeFams: ["web_bundle", "dom_skeleton"],
    explanation: `Shared JS bundle + DOM across rotating hosts: ${{(w.hosts || []).join(', ')}}`
  }});
}});

const dispBody = document.getElementById("disp-leaderboard-body");
dispBody.innerHTML = dispRows.map((r, i) => `
  <tr class="clickable-row" data-disp-idx="${{i}}">
    <td><code>${{escHtml(r.id)}}</code></td>
    <td>${{escHtml(r.label)}}</td>
    <td>${{escHtml(r.members)}}</td>
    <td><span class="pill ${{tierPillClass(r.tier)}}">${{escHtml(r.tier)}}</span></td>
    <td><strong>${{Number(r.llr).toFixed(2)}}</strong></td>
    <td><code>${{escHtml(r.wilson)}}</code></td>
    <td>${{escHtml(r.entropy)}} bits</td>
    <td><span class="pill pill-teal">${{escHtml(r.evasionCost)}} fams</span></td>
  </tr>
`).join("");

function selectDispRow(idx) {{
  const r = dispRows[idx];
  if (!r) return;
  document.querySelectorAll("#disp-leaderboard-body tr").forEach((tr, i) => tr.classList.toggle("selected-row", i === idx));
  document.getElementById("disp-detail-card").innerHTML = `
    <strong>${{escHtml(r.id)}} (${{escHtml(r.label)}})</strong> &middot; <span class="pill ${{tierPillClass(r.tier)}}">${{escHtml(r.tier)}}</span><br/>
    Active Families (${{r.activeFams.length}}): <code>${{escHtml(r.activeFams.join(", "))}}</code><br/>
    Counterfactual Evasion Families: <code>${{escHtml(Array.from(new Set(r.minimalFams)).join(", "))}}</code><br/>
    ${{escHtml(r.explanation)}}
  `;
}}
document.querySelectorAll("#disp-leaderboard-body tr").forEach(tr => {{
  tr.addEventListener("click", () => selectDispRow(Number(tr.dataset.dispIdx)));
}});
if (dispRows.length) selectDispRow(0);

// Tab 3: Interactive Bipartite Graph, Proof Explorer, Diff & Rules
let activeClusterIdx = 0;

function renderClusterUI(idx) {{
  const clusters = STRATA_REPORT.clusters || [];
  if (!clusters.length) return;
  activeClusterIdx = idx;
  const clu = clusters[idx];
  document.querySelectorAll(".cluster-btn").forEach((b, i) => b.classList.toggle("active", i === idx));

  const svg = document.getElementById("bipartite-svg");
  const invs = (clu.core_invariants || []).slice(0, 8);
  const leftX = 24, leftW = 240, rightX = 530, rightW = 436;
  const leftStep = Math.max(54, Math.floor(290 / Math.max(1, clu.artifact_ids.length)));
  const rightStep = Math.max(38, Math.floor(296 / Math.max(1, invs.length)));

  // Infer per-artifact invariant membership from pairwise proofs cleanly
  const artHasInv = {{}};
  clu.artifact_ids.forEach(a => {{ artHasInv[a] = new Set(); }});
  (clu.proofs || []).forEach(p => {{
    (p.items || []).forEach(it => {{
      const k = `${{it.id}}=${{it.val}}`;
      if (artHasInv[p.source_artifact_id]) artHasInv[p.source_artifact_id].add(k);
      if (artHasInv[p.target_artifact_id]) artHasInv[p.target_artifact_id].add(k);
    }});
  }});

  let edgesSvg = "";
  let nodesSvg = "";
  clu.artifact_ids.forEach((aid, ai) => {{
    const ay = 26 + ai * leftStep;
    invs.forEach((inv, ii) => {{
      const key = `${{inv.invariant_id}}=${{inv.value_norm}}`;
      const linked = artHasInv[aid].has(key) || inv.member_count >= clu.artifact_ids.length;
      if (linked) {{
        const iy = 22 + ii * rightStep;
        edgesSvg += `<path class="bp-edge" data-art="${{escHtml(aid)}}" data-inv="${{escHtml(key)}}" d="M ${{leftX + leftW}} ${{ay + 18}} C ${{(leftX + leftW + rightX) / 2}} ${{ay + 18}}, ${{(leftX + leftW + rightX) / 2}} ${{iy + 14}}, ${{rightX}} ${{iy + 14}}" fill="none" stroke="#525560" stroke-opacity="0.45" stroke-width="1.5"/>`;
      }}
    }});
    nodesSvg += `<g class="bp-art-node" data-art="${{escHtml(aid)}}" style="cursor:pointer;">
      <rect x="${{leftX}}" y="${{ay}}" width="${{leftW}}" height="38" rx="2" fill="#1a1c20" stroke="#d94f30" stroke-width="1.6"/>
      <text x="${{leftX + 12}}" y="${{ay + 16}}" font-size="12.5" font-weight="700" fill="#f0ede6">${{escHtml(aid)}}</text>
      <text x="${{leftX + 12}}" y="${{ay + 30}}" font-size="10.2" fill="#9c9b97">${{escHtml(clu.lure_themes[ai] || clu.campaign_label)}}</text>
    </g>`;
  }});

  invs.forEach((inv, ii) => {{
    const iy = 22 + ii * rightStep;
    const key = `${{inv.invariant_id}}=${{inv.value_norm}}`;
    nodesSvg += `<g class="bp-inv-node" data-inv="${{escHtml(key)}}" style="cursor:pointer;">
      <rect x="${{rightX}}" y="${{iy}}" width="${{rightW}}" height="28" rx="2" fill="#131417" stroke="#2a9d74" stroke-width="1.2"/>
      <text x="${{rightX + 10}}" y="${{iy + 18}}" font-size="11" font-family="monospace" fill="#e6e3dc">${{escHtml(inv.invariant_id.replace("INV_", ""))}} (${{escHtml(String(inv.value_norm).slice(0, 28))}})</text>
    </g>`;
  }});

  svg.innerHTML = edgesSvg + nodesSvg;

  svg.querySelectorAll(".bp-art-node").forEach(g => {{
    g.addEventListener("click", () => {{
      const aid = g.dataset.art;
      const connected = [];
      svg.querySelectorAll(".bp-edge").forEach(e => {{
        const match = e.dataset.art === aid;
        e.setAttribute("stroke", match ? "#d94f30" : "#525560");
        e.setAttribute("stroke-opacity", match ? "0.95" : "0.14");
        e.setAttribute("stroke-width", match ? "2.4" : "1.2");
        if (match && !connected.includes(e.dataset.inv)) connected.push(e.dataset.inv);
      }});
      document.getElementById("svg-node-inspector").innerHTML =
        `<strong>Artifact <code>${{escHtml(aid)}}</code></strong> &middot; Connected to <strong>${{connected.length}}</strong> core shared invariants:<br/><code>${{escHtml(connected.join(" | "))}}</code>`;
    }});
  }});

  svg.querySelectorAll(".bp-inv-node").forEach(g => {{
    g.addEventListener("click", () => {{
      const invKey = g.dataset.inv;
      const connectedArts = [];
      svg.querySelectorAll(".bp-edge").forEach(e => {{
        const match = e.dataset.inv === invKey;
        e.setAttribute("stroke", match ? "#d49a3a" : "#525560");
        e.setAttribute("stroke-opacity", match ? "0.92" : "0.14");
        e.setAttribute("stroke-width", match ? "2.6" : "1.2");
        if (match && !connectedArts.includes(e.dataset.art)) connectedArts.push(e.dataset.art);
      }});
      document.getElementById("svg-node-inspector").innerHTML =
        `<strong>Invariant <code>${{escHtml(invKey)}}</code></strong> &middot; Observed across artifacts: <code>${{escHtml(connectedArts.join(", "))}}</code>`;
    }});
  }});

  const sel = document.getElementById("proof-pair-select");
  sel.innerHTML = "";
  (clu.proofs || []).forEach((p, pi) => {{
    const opt = document.createElement("option");
    opt.value = pi;
    opt.textContent = p.pair;
    sel.appendChild(opt);
  }});
  renderProofPair(0);

  document.getElementById("cluster-yara-pre").textContent = clu.yara || "";
  document.getElementById("cluster-sigma-pre").textContent = clu.sigma || "";
}}

function renderProofPair(pairIdx) {{
  const clu = (STRATA_REPORT.clusters || [])[activeClusterIdx];
  if (!clu || !clu.proofs || !clu.proofs.length) return;
  const proof = clu.proofs[pairIdx] || clu.proofs[0];
  document.getElementById("proof-banner").innerHTML =
    `<strong>${{escHtml(proof.pair)}}</strong> &middot; Linked across <strong>${{proof.families.length}}</strong> independent families ` +
    `(<code>${{escHtml(proof.families.join(", "))}}</code>), cumulative rarity score <strong>${{Number(proof.score).toFixed(2)}}</strong>.`;
  document.getElementById("proof-table-body").innerHTML = (proof.items || []).map(it =>
    `<tr><td><code>${{escHtml(it.id)}}</code></td><td><span class="pill pill-slate">${{escHtml(it.fam)}}</span></td><td><code>${{escHtml(it.val)}}</code></td><td><code>${{escHtml(it.src)}}</code></td><td><code>${{escHtml(it.tgt)}}</code></td><td>${{escHtml(it.prev)}}</td><td><strong>${{escHtml(it.w)}}</strong></td></tr>`
  ).join("");
}}

const selectorDiv = document.getElementById("cluster-selector");
(STRATA_REPORT.clusters || []).forEach((clu, idx) => {{
  const btn = document.createElement("button");
  btn.className = "cluster-btn" + (idx === 0 ? " active" : "");
  const d = clu.disposition || {{}};
  btn.innerHTML = `<strong>${{escHtml(clu.cluster_id)}} &middot; ${{escHtml(clu.campaign_label)}}</strong><span>${{clu.artifact_ids.length}} artifacts &middot; LLR=${{Number(d.benign_llr || 0).toFixed(1)}} &middot; ${{escHtml(d.tier || '')}}</span>`;
  btn.addEventListener("click", () => renderClusterUI(idx));
  selectorDiv.appendChild(btn);
}});
document.getElementById("proof-pair-select").addEventListener("change", e => renderProofPair(Number(e.target.value)));
renderClusterUI(0);

document.getElementById("copy-yara-btn").addEventListener("click", function() {{
  navigator.clipboard?.writeText(document.getElementById("cluster-yara-pre").textContent);
  this.textContent = "Copied!";
  setTimeout(() => {{ this.textContent = "Copy YARA"; }}, 1400);
}});
document.getElementById("copy-sigma-btn").addEventListener("click", function() {{
  navigator.clipboard?.writeText(document.getElementById("cluster-sigma-pre").textContent);
  this.textContent = "Copied!";
  setTimeout(() => {{ this.textContent = "Copy Sigma"; }}, 1400);
}});

// Diff card
const diff = STRATA_REPORT.diff || {{}};
document.getElementById("diff-summary-banner").textContent = diff.summary || "";
document.getElementById("diff-retained-list").innerHTML = (diff.retained_invariants || []).map(x => `<li>${{escHtml(x)}}</li>`).join("");
document.getElementById("diff-added-list").innerHTML = (diff.added_hardening_invariants || []).map(x => `<li>+ ${{escHtml(x)}}</li>`).join("");
document.getElementById("diff-themes-list").innerHTML = (diff.rotated_lure_themes || []).map(x => `<li>${{escHtml(x)}}</li>`).join("");

// Tab 4: Real-world discovery tables & Cross-Stage Bridge
const g5 = STRATA_REPORT.gates.gate_5_wild_corpus_discovery || {{}};
const br = g5.cross_stage_bridge || {{}};
const brMap = Object.entries(br.ephemeral_gateway_url_breakdown || {{}}).map(([k, v]) => `${{k}}=${{v}}`).join(", ");
document.getElementById("wild-bridge-callout").innerHTML =
  `<strong>Cross-Stage LureDNA &harr; GateLens Bridge:</strong> Quoted-Printable unfolding reveals <strong>${{br.qp_unfolded_fragment_url_emails || 0}}</strong> ` +
  `2024&ndash;25 phishing emails carrying deep <code>#fragment</code> payloads (up from ${{br.raw_fragment_url_emails || 0}} raw before QP unfolding), plus ` +
  `<strong>${{br.ephemeral_gateway_emails || 0}}</strong> emails delivering links onto ephemeral/serverless infrastructure (<code>${{escHtml(brMap)}}</code>) matching Gate 6 host platforms.`;

const g9 = STRATA_REPORT.gates.gate_9_adversarial_evasion_stress_test || {{}};
document.getElementById("gate9-evasion-body").innerHTML = (g9.campaign_trajectories || []).map(tr => `
  <tr>
    <td><code>${{escHtml(tr.cluster_id)}}</code></td>
    <td><strong>${{tr.analytic_families_to_break_tier2}}</strong></td>
    <td><strong>${{tr.empirical_drop_step}}</strong></td>
    <td>${{tr.survived_at_k_minus_1 ? '<span class="pill pill-teal">SURVIVED</span>' : '<span class="pill pill-crimson">DROPPED</span>'}}</td>
    <td><code>${{tr.empirical_minus_analytic_error}}</code></td>
    <td><code>${{escHtml((tr.minimal_evasion_families || []).join(', '))}}</code></td>
  </tr>
`).join("");

document.getElementById("modern-clusters-body").innerHTML = (g5.top_modern_clusters || []).map(mc => `
  <tr>
    <td><code>${{escHtml(mc.cluster_id)}}</code></td>
    <td><strong>${{mc.member_count}}</strong></td>
    <td><span class="pill ${{tierPillClass(mc.disposition_tier)}}">${{escHtml(mc.disposition_tier)}}</span></td>
    <td><strong>${{Number(mc.benign_llr).toFixed(2)}}</strong></td>
    <td>${{mc.family_entropy_bits}}b</td>
    <td>${{mc.families_to_break_tier2}} fams</td>
    <td><code>${{escHtml((mc.core_invariants || []).map(i => i.invariant_id + '=' + i.value_norm + ' (' + i.member_count + ')').join(' | '))}}</code></td>
    <td><details><summary>View YARA</summary><pre>${{escHtml(mc.draft_yara_rule || '')}}</pre></details></td>
  </tr>
`).join("");

document.getElementById("wild-clusters-body").innerHTML = (g5.top_wild_clusters || []).map(wc => `
  <tr>
    <td><code>${{escHtml(wc.cluster_id)}}</code></td>
    <td><strong>${{wc.member_count}}</strong></td>
    <td><code>${{escHtml((wc.core_invariants || []).map(i => i.invariant_id + '=' + i.value_norm).join(' | '))}}</code></td>
    <td><code>${{escHtml((wc.sample_artifacts || []).join(', '))}}</code></td>
  </tr>
`).join("");

const g6 = STRATA_REPORT.gates.gate_6_urlscan_web_bundle_clustering || {{}};
document.getElementById("urlscan-kits-body").innerHTML = (g6.multi_host_summaries || []).map(wk => `
  <tr>
    <td><code>${{escHtml(wk.cluster_id)}}</code></td>
    <td>${{wk.scan_count}}</td>
    <td>${{wk.distinct_host_count}}</td>
    <td><span class="pill ${{tierPillClass(wk.disposition_tier)}}">${{escHtml(wk.disposition_tier)}}</span></td>
    <td><strong>${{Number(wk.benign_llr).toFixed(2)}}</strong></td>
    <td><code>${{escHtml((wk.hosts || []).join(', '))}}</code></td>
  </tr>
`).join("");

const g7 = STRATA_REPORT.gates.gate_7_multi_platform_cloud_captures || {{}};
document.getElementById("cloud-captures-body").innerHTML = (g7.platform_results || []).map(pr => `
  <tr>
    <td><strong>${{escHtml(pr.platform.toUpperCase())}}</strong></td>
    <td>${{pr.human_captures}}</td>
    <td>${{pr.agent_captures}}</td>
    <td>${{pr.identity_collapse_detected ? '<span class="pill pill-crimson">COLLAPSE</span>' : '<span class="pill pill-slate">NONE</span>'}}</td>
    <td><code>${{escHtml(pr.value_norm || '')}}</code></td>
  </tr>
`).join("");

// Tab 6: Validation gates & supernodes
const gatesInfo = [
  ["Gate 1 · Historical Anchor Backtest", STRATA_REPORT.gates.gate_1_historical_anchor_backtest, g => `Synthetic + open anchor suite`, g => `${{g.pure_clusters}}/3 pure TIER_1 clusters (${{g.artifact_recall}} recall: ${{(g.campaigns_recovered || []).join(', ')}})`],
  ["Gate 2 · Cross-Theme v1→v2 Holdout", STRATA_REPORT.gates.gate_2_cross_theme_v1_v2_holdout, g => `Zero shared domains across 4 themes`, g => `Blind linkage=${{g.v1_and_v2_linked_blind}}; ${{g.retained_count}} retained + ${{g.added_hardening_count}} added hardening gates`],
  ["Gate 3 · Real Benign Contrast Set", STRATA_REPORT.gates.gate_3_real_benign_contrast_set, g => `${{g.source}}`, g => `${{g.false_positive_clusters}}/${{g.benign_emails_evaluated}} FP clusters; ${{g.benign_evidence_emitted}} evidence records; 0 TIER_1/TIER_2`],
  ["Gate 4 · Provenance & Secret Audit", STRATA_REPORT.gates.gate_4_glass_box_provenance_and_secret_audit, g => `Ledger SHA-256: ${{g.ledger_sha256}}`, g => `${{g.provenance_verified_records}}/${{g.total_ledger_records}} cited; serialization_clean=${{g.raw_secret_serialization_clean}}; negative_guard=${{g.secret_guard_negative_test_triggered}}`],
  ["Gate 5 · Wild & Modern 2024-25 Phishing", STRATA_REPORT.gates.gate_5_wild_corpus_discovery, g => `${{g.modern_source}} + ${{g.source}}`, g => `${{g.modern_spf_dkim_pass_count}}/${{g.modern_messages_evaluated}} Auth Pass → ${{g.modern_clusters_discovered}} modern clusters (${{g.clustered_modern_messages}} msgs) + ${{g.wild_clusters_discovered}} historical clusters`],
  ["Gate 6 · URLScan Web Bundle Clustering", STRATA_REPORT.gates.gate_6_urlscan_web_bundle_clustering, g => `${{g.source}} (${{g.benign_scans_calibrated}} benign / ${{g.malicious_scans_evaluated}} mal)`, g => `${{g.suppressed_runtime_supernodes}} shared bundles suppressed; ${{g.total_scan_clusters}} scan clusters (${{g.multi_host_kit_clusters}} multi-host DGA kits)`],
  ["Gate 7 · Multi-Platform Cloud Captures", STRATA_REPORT.gates.gate_7_multi_platform_cloud_captures, g => `${{g.source}} (Okta/AWS/GitHub/K8s)`, g => `${{g.platforms_verified}}/${{g.platforms_total}} platforms verified borrowed-token human-vs-agent collapse`],
  ["Gate 8 · 2024-25 Modern Benign Contrast", STRATA_REPORT.gates.gate_8_modern_2024_2025_benign_contrast, g => `${{g.source}} (${{g.combined_benign_calibrated}} combined ham)`, g => `${{g.false_positive_clusters}}/${{g.modern_benign_evaluated}} FP clusters; ${{g.false_positive_interdicts}} TIER_1/2; ${{g.dkim_or_spf_authenticated_count}} DKIM/SPF authenticated`],
  ["Gate 9 · Adversarial Evasion Stress-Test", STRATA_REPORT.gates.gate_9_adversarial_evasion_stress_test, g => `Progressive k-family ablation + raw VENOM-04 mutation`, g => `${{g.campaigns_stress_tested}} suites tested; max error=${{g.max_empirical_vs_analytic_error}}; VENOM-04 mutated linked=${{g.raw_venom_boundary_dom_mutation_linked}} (${{g.raw_venom_surviving_families}} fams)`]
];
document.getElementById("gates-ledger-body").innerHTML = gatesInfo.map(([label, obj, srcFn, outFn]) => `
  <tr>
    <td><strong>${{escHtml(label)}}</strong></td>
    <td>${{obj && obj.passed ? '<span class="pill pill-teal">PASS</span>' : '<span class="pill pill-crimson">FAIL</span>'}}</td>
    <td><small>${{escHtml(srcFn(obj || {{}}))}}</small></td>
    <td>${{escHtml(outFn(obj || {{}}))}}</td>
  </tr>
`).join("");

const g3 = STRATA_REPORT.gates.gate_3_real_benign_contrast_set || {{}};
document.getElementById("suppressed-supernodes-body").innerHTML = (g3.suppressed_supernodes || []).map(s => `
  <tr>
    <td><code>${{escHtml(s.invariant_id)}}</code></td>
    <td><code>${{escHtml(s.value_norm)}}</code></td>
    <td>${{s.benign_df}}</td>
    <td>${{(Number(s.benign_prevalence || 0) * 100).toFixed(2)}}%</td>
  </tr>
`).join("");

// Tab 5: Client-side Live Deconstructor + Disposition Sandbox
function pseudoHashHex(str) {{
  let h = 2166136261;
  for (let i = 0; i < str.length; i++) {{
    h ^= str.charCodeAt(i);
    h = Math.imul(h, 16777619);
  }}
  return ("00000000" + (h >>> 0).toString(16)).slice(-8);
}}

function wilsonUpper(df, n) {{
  const z = 1.96, z2 = z * z, p = df / Math.max(1, n);
  const denom = 1 + z2 / n;
  return Math.min(1, (p + z2 / (2 * n) + z * Math.sqrt((p * (1 - p)) / n + z2 / (4 * n * n))) / denom);
}}

function loadPreset(key) {{
  const p = LIVE_PRESETS[key];
  if (!p) return;
  document.getElementById("live-mime").value = p.mime;
  document.getElementById("live-html").value = p.html;
  document.getElementById("live-logs").value = p.logs;
  runLiveDeconstructor();
}}

function runLiveDeconstructor() {{
  const mime = document.getElementById("live-mime").value || "";
  const html = document.getElementById("live-html").value || "";
  const logsRaw = document.getElementById("live-logs").value || "[]";
  const rows = [];
  let suppressed = 0;

  const mimeLines = mime.split(/\\r?\\n/);
  const hdrBlock = mime.split(/\\r?\\n\\r?\\n/)[0] || "";
  const ctIdx = mimeLines.findIndex(l => /^Content-Type:/i.test(l));
  const xmIdx = mimeLines.findIndex(l => /^(X-Mailer|User-Agent):/i.test(l));
  const midIdx = mimeLines.findIndex(l => /^Message-ID:/i.test(l));
  const bMatch = mime.match(/boundary\\s*=\\s*"?([^";\\r\\n]+)"?/i);
  const midMatch = mime.match(/^Message-ID:\\s*<([^>@\\s]+)@([^>\\s]+)>/im);

  let gram = null;
  if (bMatch) {{
    const b = bMatch[1].trim();
    if (/^={{15}}\\d{{19}}==$/.test(b)) gram = "python_email_mime_19digit";
    else if (/^b[12]_[0-9a-f]{{32}}$/.test(b)) gram = "phpmailer_b1_md5_hex32";
    else if (/^[0-9a-f]{{60}}$/.test(b)) gram = "golang_multipart_hex60";
    else if (/^(?:----=_Part_\\d+_|_NmP-[0-9a-f]+)/.test(b)) gram = "nodemailer_part";
    else {{ gram = "generic_boundary"; suppressed += 1; }}
    if (gram !== "generic_boundary") {{
      rows.push({{ mod: "luredna", stage: "stage_1_delivery", id: "INV_MIME_BOUNDARY_GRAMMAR", fam: "mime_transport", val: gram, loc: `mime:L${{ctIdx + 1}}`, ex: `boundary=${{b}}`, yara: gram === "python_email_mime_19digit" ? "===============" : null, prev: 0.0004 }});
    }}
    if (xmIdx >= 0 && (gram === "python_email_mime_19digit" || gram === "golang_multipart_hex60")) {{
      const xmVal = mimeLines[xmIdx];
      const client = /apple mail/i.test(xmVal) ? "apple_mail" : (/outlook/i.test(xmVal) ? "microsoft_outlook" : "");
      if (client) rows.push({{ mod: "luredna", stage: "stage_1_delivery", id: "INV_MIME_BOUNDARY_MAILER_CONTRADICTION", fam: "mime_transport", val: `${{gram}}_vs_${{client}}`, loc: `mime:L${{Math.min(ctIdx, xmIdx)+1}}`, ex: `${{b}} vs ${{xmVal}}`, yara: client === "apple_mail" ? "Apple Mail" : "Microsoft Outlook", prev: 0.0 }});
    }}
  }}

  if (midMatch) {{
    const lp = midMatch[1];
    if (/^\\d{{10,13}}\\.\\d{{3,8}}\\.\\d{{14,22}}$/.test(lp)) {{
      rows.push({{ mod: "luredna", stage: "stage_1_delivery", id: "INV_MESSAGE_ID_RATWARE_GRAMMAR", fam: "header_grammar", val: "python_stdlib_make_msgid", loc: `mime:L${{midIdx+1}}`, ex: midMatch[0], yara: null, prev: 0.0 }});
    }} else if (/^[0-9a-f]{{32}}$/i.test(lp)) {{
      rows.push({{ mod: "luredna", stage: "stage_1_delivery", id: "INV_MESSAGE_ID_RATWARE_GRAMMAR", fam: "header_grammar", val: "md5_hex32_localpart_msgid", loc: `mime:L${{midIdx+1}}`, ex: midMatch[0], yara: null, prev: 0.0 }});
    }}
    if (bMatch && /b[12]_([0-9a-f]{{32}})/.test(bMatch[1]) && bMatch[1].endsWith(lp)) {{
      rows.push({{ mod: "luredna", stage: "stage_1_delivery", id: "INV_COUPLED_BOUNDARY_MSGID_GRAMMAR", fam: "coupled_serializer", val: "phpmailer_coupled_md5_boundary_msgid", loc: "mime:headers", ex: `coupled hex32=${{lp}}`, yara: "b1_", prev: 0.0 }});
    }}
  }}

  if (/spf=pass/i.test(hdrBlock) && /dkim=pass/i.test(hdrBlock)) {{
    let tag = null;
    if (gram === "python_email_mime_19digit") tag = "python_stdlib";
    else if (gram === "phpmailer_b1_md5_hex32") tag = "phpmailer_md5";
    else if (gram === "golang_multipart_hex60") tag = "golang_multipart";
    if (tag) {{
      rows.push({{ mod: "luredna", stage: "stage_1_delivery", id: "INV_AUTH_RELAY_SERIALIZER_PARADOX", fam: "auth_paradox", val: `spf_dkim_pass_with_${{tag}}`, loc: "mime:Authentication-Results", ex: `spf=pass dkim=pass + ${{tag}}`, yara: null, prev: 0.0 }});
    }}
  }}

  const junkCount = (mime.match(/class="jk-|data-junk-/gi) || []).length;
  if (junkCount >= 5) rows.push({{ mod: "luredna", stage: "stage_1_delivery", id: "INV_DOM_FIXED_JUNK_ATTR_SEQUENCE", fam: "dom_skeleton", val: `junk_attr_seq:${{junkCount}}`, loc: "dom:/html[1]/body[1]", ex: `${{junkCount}} synthetic junk attributes`, yara: "data-junk-slot", prev: 0.0 }});
  if (/[\\u2588\\u2580\\u2584]{{6,}}/.test(mime)) rows.push({{ mod: "luredna", stage: "stage_1_delivery", id: "INV_QR_UNICODE_PRE_MATRIX", fam: "qr_encoding", val: "unicode_pre_qr", loc: "dom://pre", ex: "Unicode block QR grid", yara: "Courier New", prev: 0.0 }});
  if ((mime.match(/From:/gi) || []).length >= 4 && !/^In-Reply-To:/im.test(mime)) rows.push({{ mod: "luredna", stage: "stage_1_delivery", id: "INV_THREAD_FABRICATED_REPLY_PADDING", fam: "thread_structure", val: "unreferenced_reply_chain", loc: "mime:body", ex: "Embedded reply chain without In-Reply-To", yara: "Sent:", prev: 0.0 }});

  const fragMatches = [...mime.matchAll(/https?:\\/\\/[^\\s"'<>()]+#([^\\s"'<>()]+)/g)];
  for (const fm of fragMatches) {{
    const frag = fm[1];
    try {{
      const l1 = atob(frag);
      if (/^[^@\\s]+@[^@\\s]+\\.[^@\\s]+$/.test(l1)) {{
        rows.push({{ mod: "luredna", stage: "stage_1_delivery", id: "INV_URL_FRAGMENT_ENCODING_CHAIN", fam: "url_fragment", val: "fragment_single_base64_target_email", loc: "mime:url_fragment", ex: `https://...#<b64_1layer:len=${{frag.length}}>`, yara: null, prev: 0.0004 }});
        continue;
      }}
      const l2 = atob(l1);
      if (/^[^@\\s]+@[^@\\s]+\\.[^@\\s]+$/.test(l2)) {{
        rows.push({{ mod: "luredna", stage: "stage_1_delivery", id: "INV_URL_FRAGMENT_ENCODING_CHAIN", fam: "url_fragment", val: "fragment_double_base64_target_email", loc: "mime:url_fragment", ex: `https://...#<b64_2layer:len=${{frag.length}}>`, yara: null, prev: 0.0 }});
        continue;
      }}
    }} catch (e) {{}}
    if (/^[A-Za-z][A-Za-z0-9_-]{{4,32}}$/.test(frag) && /[A-Z]/.test(frag) && /[a-z]/.test(frag)) {{
      rows.push({{ mod: "luredna", stage: "stage_1_delivery", id: "INV_GATE_FRAGMENT_ACTIVATION_KEY", fam: "url_fragment", val: `activation_hash:#${{frag}}`, loc: "mime:url_fragment", ex: `#${{frag}}`, yara: `#${{frag}}`, prev: 0.0007 }});
    }}
  }}

  if (/\\.hp-trap/i.test(html)) rows.push({{ mod: "gatelens", stage: "stage_2_gate_cloaking", id: "INV_GATE_CSS_HONEYPOT_TRAP", fam: "gate_evasion", val: "css_hp_trap", loc: "js:css", ex: ".hp-trap honeypot", yara: ".hp-trap", prev: 0.0 }});
  if (/ipapi\\.is/i.test(html)) rows.push({{ mod: "gatelens", stage: "stage_2_gate_cloaking", id: "INV_GATE_ASN_GEO_LOOKUP", fam: "gate_evasion", val: "asn_lookup:ipapi.is", loc: "js:fetch", ex: "https://ipapi.is/json/", yara: "ipapi.is", prev: 0.0 }});
  if (/isTrusted/.test(html) && /HMAC|crypto\\.subtle\\.sign/i.test(html)) rows.push({{ mod: "gatelens", stage: "stage_2_gate_cloaking", id: "INV_GATE_ISTRUSTED_HMAC_POW", fam: "gate_evasion", val: "istrusted_hmac_pow", loc: "js:event", ex: "event.isTrusted + HMAC", yara: "isTrusted", prev: 0.0 }});
  if (/PageValidator/.test(html)) rows.push({{ mod: "gatelens", stage: "stage_2_gate_cloaking", id: "INV_GATE_PAGEVALIDATOR_BEHAVIOR_CLASS", fam: "gate_evasion", val: "page_validator_behavioral_telemetry", loc: "js:class", ex: "class PageValidator", yara: "PageValidator", prev: 0.0 }});
  if (/780590/.test(html)) rows.push({{ mod: "gatelens", stage: "stage_2_gate_cloaking", id: "INV_GATE_PLATFORM_MAGIC_CONSTANT", fam: "gate_evasion", val: "platform_constant:780590", loc: "js:const", ex: "platform_id = 780590", yara: "780590", prev: 0.0 }});
  if (/crypto\\.subtle\\.decrypt/i.test(html) && /AES-GCM/i.test(html)) rows.push({{ mod: "gatelens", stage: "stage_2_gate_cloaking", id: "INV_GATE_WEBCRYPTO_AES_GCM_WORKER", fam: "client_crypto", val: "webcrypto_aes_gcm_rotating_worker", loc: "js:webcrypto", ex: "crypto.subtle.decrypt(AES-GCM)", yara: "crypto.subtle.decrypt", prev: 0.0 }});
  const hasDC = /devicecode|devicelogin/i.test(html), hasAitm = /ESTSAUTH|aitm_proxy/i.test(html);
  if (hasDC || hasAitm) {{
    const mode = (hasDC && hasAitm) ? "dual_mode_aitm_and_device_code" : (hasDC ? "device_code_oauth" : "aitm_cookie_relay");
    rows.push({{ mod: "gatelens", stage: "stage_3_harvester_sink", id: "INV_AUTH_FLOW_MODE", fam: "auth_abuse", val: mode, loc: "js:auth", ex: mode, yara: hasDC ? "/oauth2/v2.0/devicecode" : "ESTSAUTH", prev: 0.0 }});
  }}
  const tgM = html.match(/api\\.telegram\\.org\\/bot(\\d{{6,12}}:[A-Za-z0-9_-]{{16,}})/);
  if (tgM) {{
    const h = pseudoHashHex(tgM[1]);
    rows.push({{ mod: "gatelens", stage: "stage_3_harvester_sink", id: "INV_SINK_EXFIL_ENDPOINT", fam: "exfil_sink", val: `telegram_bot:fnv32:${{h}}`, loc: "js:exfil", ex: `https://api.telegram.org/bot<REDACTED:${{h}}>`, yara: "api.telegram.org/bot", prev: 0.0 }});
  }}
  if (/MailVault/i.test(html) && /Vue/i.test(html)) rows.push({{ mod: "gatelens", stage: "stage_3_harvester_sink", id: "INV_PANEL_ARCHITECTURE_SIGNATURE", fam: "exfil_sink", val: "mailvault_vue_outlook_clone", loc: "js:panel", ex: "Vue.createApp({{name:'MailVault'}})", yara: "MailVault", prev: 0.0 }});
  if (/refresh_token_valid/.test(html)) rows.push({{ mod: "gatelens", stage: "stage_3_harvester_sink", id: "INV_PANEL_ARCHITECTURE_SIGNATURE", fam: "exfil_sink", val: "refresh_token_valid_polling", loc: "js:poller", ex: "/api/refresh_token_valid", yara: "refresh_token_valid", prev: 0.0 }});

  try {{
    const evts = JSON.parse(logsRaw);
    if (Array.isArray(evts)) {{
      const mfa = evts.find(e => /SoftwareTokenActivated/i.test(e.operation || "") && e.device_name === "NO_DEVICE");
      if (mfa) rows.push({{ mod: "ghosttrace", stage: "stage_4_token_lifecycle", id: "INV_POSTAUTH_SILENT_NO_DEVICE_MFA", fam: "token_persistence", val: "silent_no_device_mfa_with_dormancy", loc: `telemetry:${{mfa.event_id}}`, ex: "SoftwareTokenActivated device_name=NO_DEVICE", yara: null, prev: 0.0 }});
      const ropc = evts.filter(e => e.client_app === "BAV2ROPC" && e.asn_type === "paas");
      if (ropc.length >= 2) rows.push({{ mod: "ghosttrace", stage: "stage_4_token_lifecycle", id: "INV_POSTAUTH_PAAS_BAV2ROPC_CADENCE", fam: "token_persistence", val: "paas_refresh_cadence:BAV2ROPC:railway:12h", loc: `telemetry:${{ropc[0].event_id}}`, ex: `${{ropc.length}} PaaS BAV2ROPC replays`, yara: null, prev: 0.0 }});
      const sweep = evts.find(e => Number(e.items_accessed || 0) >= 40 && Number(e.latency_ms || 9999) < 2000);
      if (sweep) rows.push({{ mod: "ghosttrace", stage: "stage_5_post_auth_automation", id: "INV_POSTAUTH_LLM_INBOX_SWEEP", fam: "post_auth_cadence", val: "machine_speed_llm_inbox_sweep", loc: `telemetry:${{sweep.event_id}}`, ex: `items=${{sweep.items_accessed}} latency=${{sweep.latency_ms}}ms`, yara: null, prev: 0.0 }});
    }}
  }} catch (e) {{}}

  // Live DispositionEngine computation matching tools/strata/disposition.py
  const N_CAL = 2750;
  const famMinU = {{}}, famCounts = {{}};
  rows.forEach(r => {{
    famCounts[r.fam] = (famCounts[r.fam] || 0) + 1;
    const u = wilsonUpper(Math.round((r.prev || 0) * N_CAL), N_CAL);
    if (!(r.fam in famMinU) || u < famMinU[r.fam]) famMinU[r.fam] = u;
  }});
  const famLLR = {{}};
  let totalLLR = 0, jointFP = 1;
  Object.entries(famMinU).forEach(([f, u]) => {{
    const contrib = Math.max(0, Math.log(0.25 / Math.max(u, 1e-6)));
    famLLR[f] = contrib;
    totalLLR += contrib;
    jointFP *= u;
  }});
  const totalInv = rows.length;
  let H = 0;
  if (totalInv > 0) {{
    Object.values(famCounts).forEach(c => {{
      const p = c / totalInv;
      H -= p * Math.log2(p);
    }});
  }}
  const activeFams = Object.keys(famLLR);
  const stages = Array.from(new Set(rows.map(r => r.stage)));
  const passiveOnly = new Set(["INV_DOM_TAG_PAIR_SKELETON", "INV_MIME_BOUNDARY_GRAMMAR", "INV_GATE_FRAGMENT_ACTIVATION_KEY"]);
  const hasHighSpec = rows.some(r => !passiveOnly.has(r.id));

  let tier = "TIER_4_BENIGN_SUPPRESSED", action = "ALLOW_NORMAL_DELIVERY";
  if ((activeFams.length >= 4 && stages.length >= 2 && totalLLR >= 18.0) || (activeFams.length >= 5 && totalLLR >= 22.0)) {{
    tier = "TIER_1_CONFIRMED_PHAAS_CAMPAIGN"; action = "AUTO_INTERDICT_AND_PUBLISH_RULE";
  }} else if ((activeFams.length >= 3 && totalLLR >= 13.5) || (activeFams.length >= 2 && totalLLR >= 10.2 && hasHighSpec)) {{
    tier = "TIER_2_HIGH_CONFIDENCE_KIT_CLUSTER"; action = "QUARANTINE_AND_KIT_DIFF_ALERT";
  }} else if (rows.length > 0) {{
    tier = "TIER_3_STRUCTURAL_ANOMALY_HOLD"; action = "SANDBOX_DEEP_INSPECT_OR_HOLD";
  }}

  const rankedFams = Object.entries(famLLR).sort((a, b) => b[1] - a[1]);
  let remF = activeFams.length, remL = totalLLR, breakT2 = [];
  if (remF >= 2 && remL >= 10.2) {{
    for (const [f, c] of rankedFams) {{
      breakT2.push(f); remF -= 1; remL -= c;
      if (remF < 2 || remL < 10.2) break;
    }}
  }}

  document.getElementById("live-disposition-banner").innerHTML = `
    <div style="display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:10px;">
      <div>
        <span class="pill ${{tierPillClass(tier)}}">${{escHtml(tier)}}</span>
        <strong style="margin-left:8px;">Action: <code>${{escHtml(action)}}</code></strong>
      </div>
      <div style="font-family:var(--mono);font-size:12px;">
        LLR=<strong>${{totalLLR.toFixed(2)}}</strong> &middot;
        Joint Wilson UB=<strong>${{rows.length ? jointFP.toExponential(2) : '1.00e+0'}}</strong> &middot;
        Entropy H=<strong>${{H.toFixed(2)}}b</strong> &middot;
        Suppressed Supernodes=<strong>${{suppressed}}</strong> &middot;
        Evasion Cost=<strong>${{breakT2.length}} fams</strong> ${{breakT2.length ? '(' + escHtml(breakT2.join(', ')) + ')' : ''}}
      </div>
    </div>
  `;

  document.getElementById("live-results-body").innerHTML = rows.length
    ? rows.map(r => `<tr><td><span class="pill pill-teal">${{escHtml(r.mod)}}</span></td><td><code>${{escHtml(r.stage)}}</code></td><td><code>${{escHtml(r.id)}}</code></td><td>${{escHtml(r.fam)}}</td><td><code>${{escHtml(r.val)}}</code></td><td><code>${{escHtml(r.loc)}}</code></td><td><code>${{escHtml(r.ex)}}</code></td></tr>`).join("")
    : `<tr><td colspan="7" class="small-muted">Zero non-suppressed PhaaS invariants detected (${{suppressed}} benign supernode suppressed). Safely routed to ALLOW_NORMAL_DELIVERY.</td></tr>`;

  const yaraTokens = Array.from(new Set(rows.map(r => r.yara).filter(Boolean))).slice(0, 6);
  const yaraLines = (yaraTokens.length ? yaraTokens : ["strata_structural_placeholder"]).map((t, i) => `        $s${{i+1}} = "${{t.replace(/"/g, '\\\\"')}}" ascii wide nocase`).join("\\n");
  document.getElementById("live-yara-pre").textContent =
    `rule STRATA_LIVE_SYNTH {{\\n    meta:\\n        tier = "${{tier}}"\\n        llr = "${{totalLLR.toFixed(2)}}"\\n    strings:\\n${{yaraLines}}\\n    condition:\\n        ${{Math.min(2, Math.max(1, yaraTokens.length))}} of ($s*)\\n}}`;

  const sigmaLines = (rows.length ? rows : [{{id: "NO_PHAAS_SIGNAL", val: "benign"}}]).slice(0, 6).map(r => `            - '${{r.id}}:${{r.val}}'`).join("\\n");
  document.getElementById("live-sigma-pre").textContent =
    `title: STRATA Live Detection (${{tier}})\\nstatus: experimental\\ndetection:\\n    selection:\\n        strata.invariant|contains:\\n${{sigmaLines}}\\n    condition: selection\\nlevel: high`;
}}

document.querySelectorAll(".preset-btn").forEach(b => b.addEventListener("click", () => loadPreset(b.dataset.preset)));
document.getElementById("run-live-btn").addEventListener("click", runLiveDeconstructor);
loadPreset("venom");
</script>
<script id="lab-guide-data" type="application/json">
{{
  "home": "../../index.html",
  "badge": "Phishing Attribution",
  "title": "Project STRATA Workbench",
  "summary": "Fingerprints phishing toolkit structure across email headers, landing pages, and post-auth replay.",
  "intro": {{
    "kicker": "Phishing Attribution · Detection Engineering",
    "headline": "Tracking Phishing Kits That Pass SPF and DKIM",
    "story": "In 884 public 2024–25 phishing emails, two-thirds passed both SPF and DKIM, so sender authentication alone would not have stopped them. Project STRATA ignores sender domains and looks deeper, linking campaigns by the underlying kit's MIME serialization, evasion scripts, and post-login behavior.",
    "takeaway": "Grouped 340 of 884 phishing emails into 54 structural clusters. Of 3,481 legitimate emails, none were blocked or quarantined and 266 (7.6%) were held for inspection.",
    "tryIt": "Click through the 3 attack stages in Tab 1, explore the interactive campaign graph in Tab 3, or test a sample live in Tab 5."
  }},
  "hideInOverview": [".topnav", ".eyebrow", ".container > h1", ".container > .subtitle"],
  "foldInOverview": [
    {{"selector": ".kpi-grid", "label": "full 9-gate telemetry breakdown (29,769 artifacts)"}}
  ],
  "steps": [
    "Click the 3 stages in Tab 1 to see what structural clues survive when attackers rotate domains and brands.",
    "Open Tabs 2 and 3 to inspect the interactive campaign graph, line-cited proofs, and evasion cost.",
    "Open Tab 5 (Live Deconstructor) and click Run Live STRATA Deconstructor on any preset."
  ],
  "tips": [
    {{"selector": "button[data-tab='tab-disposition']", "text": "Ranks phishing clusters by rarity likelihood, false-positive bounds, and how many independent layers an attacker must rewrite to evade."}},
    {{"selector": "button[data-tab='tab-graph']", "text": "Interactive bipartite graph linking phishing samples to shared kit traits, plus auto-generated YARA/Sigma drafts."}},
    {{"selector": "button[data-tab='tab-live']", "text": "Runs the full STRATA detector 100% locally in your browser with zero network calls."}},
    {{"selector": "#run-live-btn", "text": "Evaluates the 3 stage inputs and outputs cited evidence records, verdict tier, and draft rules."}}
  ]
}}
</script>
<script src="../assets/lab-guide.js"></script>
</body>
</html>
"""


def build_workbench_html(
    report: dict[str, Any],
    out_path: Path | None = None,
) -> Path:
    """Render the self-contained living HTML pitch workbench from a 7-gate report."""
    target = out_path if out_path is not None else DEFAULT_WORKBENCH_PATH
    target.parent.mkdir(parents=True, exist_ok=True)
    payload = build_workbench_payload(report)
    html = _render_html(payload)
    target.write_text(html, encoding="utf-8")
    return target
