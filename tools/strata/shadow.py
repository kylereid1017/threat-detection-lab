"""Turnkey Phase 1 batch shadow runner and self-contained dossier generator."""

from __future__ import annotations

import html as html_lib
import json
from collections import Counter
from dataclasses import asdict
from pathlib import Path
from typing import Any

from tools.strata.acquire_modern_corpus import iter_mbox_messages
from tools.strata.adapters import HMACPrivacyTokenizer, WarehouseBatchAdapter
from tools.strata.bipartite_graph import BipartiteInvariantGraph
from tools.strata.disposition import (
    TIER_1_CONFIRMED_PHAAS_CAMPAIGN,
    TIER_2_HIGH_CONFIDENCE_KIT_CLUSTER,
    DispositionEngine,
)
from tools.strata.eval_gates import load_real_benign_corpus
from tools.strata.gatelens import GateLensExtractor
from tools.strata.ghosttrace import GhostTraceExtractor
from tools.strata.luredna import LureDNAExtractor
from tools.strata.models import ArtifactRecord, EvidenceRecord
from tools.strata.plugins import InvariantPluginRegistry


def load_shadow_inputs(path: Path, *, max_mbox_messages: int = 2000) -> list[dict[str, Any]]:
    """Load raw email/gate/identity records from .jsonl, .mbox, .eml, .html, or a directory."""
    if not path.exists():
        raise FileNotFoundError(f"Shadow batch input path not found: {path}")

    rows: list[dict[str, Any]] = []
    if path.is_dir():
        for child in sorted(path.iterdir()):
            if child.is_file() and child.suffix.lower() in (".jsonl", ".mbox", ".eml", ".html", ".htm", ".js"):
                rows.extend(load_shadow_inputs(child, max_mbox_messages=max_mbox_messages))
        return rows

    suffix = path.suffix.lower()
    if suffix == ".jsonl":
        for idx, line in enumerate(path.read_text(encoding="utf-8", errors="replace").splitlines(), start=1):
            stripped = line.strip()
            if not stripped:
                continue
            obj = json.loads(stripped)
            if "case_id" not in obj and "artifact_id" not in obj:
                obj["artifact_id"] = f"{path.stem}-{idx:04d}"
            rows.append(obj)
        return rows

    if suffix == ".mbox":
        for idx, raw_msg in enumerate(iter_mbox_messages(path, limit=max_mbox_messages), start=1):
            rows.append(
                {
                    "artifact_id": f"{path.stem}-{idx:04d}",
                    "timestamp_utc": "2026-11-20T00:00:00Z",
                    "lure_theme": path.stem,
                    "raw_mime": raw_msg,
                }
            )
        return rows

    if suffix in (".html", ".htm", ".js"):
        rows.append(
            {
                "artifact_id": path.stem,
                "timestamp_utc": "2026-11-20T00:00:00Z",
                "lure_theme": "captured_gate",
                "raw_html_js": path.read_text(encoding="utf-8", errors="replace"),
            }
        )
        return rows

    rows.append(
        {
            "artifact_id": path.stem,
            "timestamp_utc": "2026-11-20T00:00:00Z",
            "lure_theme": "single_eml",
            "raw_mime": path.read_text(encoding="utf-8", errors="replace"),
        }
    )
    return rows


def render_shadow_dossier_html(summary: dict[str, Any]) -> str:
    """Render a self-contained offline HTML triage dossier for a shadow batch run."""
    esc = html_lib.escape
    tb = summary.get("tier_breakdown", {})
    clu_rows = []
    for clu in summary.get("clusters", []):
        disp = clu.get("disposition", {})
        cf = disp.get("counterfactual", {})
        core = ", ".join(
            f"{i['invariant_id']}={i['value_norm']}" for i in clu.get("core_invariants", [])[:4]
        )
        clu_rows.append(
            f"<tr>"
            f"<td><code>{esc(clu['cluster_id'])}</code></td>"
            f"<td><strong>{len(clu.get('artifact_ids', []))}</strong></td>"
            f"<td><code>{esc(str(disp.get('tier', '')))}</code></td>"
            f"<td><strong>{float(disp.get('benign_llr', 0.0)):.2f}</strong></td>"
            f"<td>{cf.get('families_to_break_tier2', 0)} fams</td>"
            f"<td><code>{esc(core)}</code></td>"
            f"<td><details><summary>YARA / Sigma</summary>"
            f"<pre>{esc(clu.get('draft_yara_rule', ''))}</pre>"
            f"<pre>{esc(clu.get('draft_sigma_rule', ''))}</pre></details></td>"
            f"</tr>"
        )

    singleton_rows = []
    for item in summary.get("high_risk_singletons", [])[:25]:
        singleton_rows.append(
            f"<tr>"
            f"<td><code>{esc(item['artifact_id'])}</code></td>"
            f"<td><code>{esc(item['tier'])}</code></td>"
            f"<td><strong>{float(item['benign_llr']):.2f}</strong></td>"
            f"<td><code>{esc(', '.join(item.get('active_families', [])))}</code></td>"
            f"<td>{esc(item.get('rationale', ''))}</td>"
            f"</tr>"
        )

    clu_html = "".join(clu_rows) or '<tr><td colspan="7">No multi-artifact clusters formed in this slice.</td></tr>'
    s_html = "".join(singleton_rows) or '<tr><td colspan="5">No standalone TIER_1 or TIER_2 singletons flagged.</td></tr>'

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>Project STRATA — Shadow Batch Attribution Dossier</title>
<style>
  body {{ font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif; margin: 0; background: #faf8f4; color: #191816; line-height: 1.55; }}
  .wrap {{ max-width: 1140px; margin: 0 auto; padding: 28px 22px 64px; }}
  h1, h2 {{ font-family: Georgia, serif; }}
  .kpis {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(190px, 1fr)); gap: 12px; margin: 18px 0 24px; }}
  .kpi {{ background: #fff; border: 1px solid #dfd9ce; border-radius: 8px; padding: 13px 15px; }}
  .kpi-lbl {{ font-family: monospace; font-size: 11px; text-transform: uppercase; color: #5a564f; }}
  .kpi-val {{ font-family: Georgia, serif; font-size: 24px; font-weight: 700; margin-top: 4px; }}
  .card {{ background: #fff; border: 1px solid #dfd9ce; border-radius: 8px; padding: 18px; margin-bottom: 18px; overflow-x: auto; }}
  table {{ width: 100%; border-collapse: collapse; font-size: 13px; }}
  th, td {{ text-align: left; padding: 8px 9px; border-bottom: 1px solid #dfd9ce; vertical-align: top; }}
  th {{ font-family: monospace; font-size: 11px; text-transform: uppercase; background: #f3efe8; color: #5a564f; }}
  code, pre {{ font-family: Consolas, monospace; font-size: 12px; }}
  pre {{ background: #1c1b19; color: #f4f1ea; padding: 10px; border-radius: 6px; overflow-x: auto; }}
</style>
</head>
<body>
<div class="wrap">
  <h1>Project STRATA &mdash; Turnkey Shadow Batch Dossier</h1>
  <p>
    <strong>Candidate Source:</strong> <code>{esc(str(summary.get('candidate_source', '')))}</code> &middot;
    <strong>Benign Calibration:</strong> <code>{esc(str(summary.get('benign_baseline_source', '')))}</code> ({summary.get('benign_count', 0):,} benign) &middot;
    <strong>HMAC Privacy Boundary:</strong> Active
  </p>
  <div class="kpis">
    <div class="kpi"><div class="kpi-lbl">Candidates Scrubbed</div><div class="kpi-val">{summary.get('candidates_evaluated', 0):,}</div></div>
    <div class="kpi"><div class="kpi-lbl">Clusters Discovered</div><div class="kpi-val">{summary.get('clusters_discovered', 0)}</div></div>
    <div class="kpi"><div class="kpi-lbl">TIER_1 Confirmed</div><div class="kpi-val">{tb.get(TIER_1_CONFIRMED_PHAAS_CAMPAIGN, 0)}</div></div>
    <div class="kpi"><div class="kpi-lbl">TIER_2 High-Conf</div><div class="kpi-val">{tb.get(TIER_2_HIGH_CONFIDENCE_KIT_CLUSTER, 0)}</div></div>
    <div class="kpi"><div class="kpi-lbl">Suppressed Supernodes</div><div class="kpi-val">{len(summary.get('suppressed_supernodes', []))}</div></div>
  </div>
  <div class="card">
    <h2>Recovered Structural Clusters</h2>
    <table>
      <thead><tr><th>Cluster ID</th><th>Members</th><th>Disposition Tier</th><th>LLR</th><th>Evasion Cost</th><th>Core Invariants</th><th>Compiled Rules</th></tr></thead>
      <tbody>{clu_html}</tbody>
    </table>
  </div>
  <div class="card">
    <h2>Standalone TIER_1 / TIER_2 Triage Alerts</h2>
    <table>
      <thead><tr><th>Artifact ID</th><th>Disposition Tier</th><th>LLR</th><th>Active Families</th><th>Rationale</th></tr></thead>
      <tbody>{s_html}</tbody>
    </table>
  </div>
</div>
</body>
</html>
"""


def run_shadow_batch(
    candidate_path: Path,
    *,
    benign_path: Path | None = None,
    hmac_salt: str = "strata-shadow-ephemeral-salt",
    out_dossier: Path | None = None,
    export_json: Path | None = None,
) -> dict[str, Any]:
    """Scrub, calibrate, cluster, score, and optionally emit JSON + HTML dossier in one call."""
    tokenizer = HMACPrivacyTokenizer(hmac_salt)
    adapter = WarehouseBatchAdapter(tokenizer=tokenizer)

    cand_rows = load_shadow_inputs(candidate_path)
    if benign_path is not None:
        benign_rows = load_shadow_inputs(benign_path)
        benign_source = f"custom_baseline ({benign_path.name})"
        cand_arts, benign_arts = adapter.ingest_window(cand_rows, benign_rows)
    else:
        benign_arts, benign_source = load_real_benign_corpus()
        cand_arts, _ = adapter.ingest_window(cand_rows, [])

    lure_ext = LureDNAExtractor()
    gate_ext = GateLensExtractor()
    ghost_ext = GhostTraceExtractor()
    registry = InvariantPluginRegistry.default_registry()
    disp_engine = DispositionEngine()

    def _extract_all(art: ArtifactRecord) -> list[EvidenceRecord]:
        return (
            lure_ext.extract(art)
            + gate_ext.extract(art)
            + ghost_ext.extract(art)
            + registry.run_for_module("luredna", art)
            + registry.run_for_module("gatelens", art)
            + registry.run_for_module("ghosttrace", art)
        )

    benign_evs: list[EvidenceRecord] = []
    for b_art in benign_arts:
        benign_evs.extend(_extract_all(b_art))

    graph = BipartiteInvariantGraph()
    total_benign = max(1, len(benign_arts))
    graph.calibrate_benign_prevalence(benign_evs, total_benign)

    tier_counts: Counter[str] = Counter()
    high_risk_singletons: list[dict[str, Any]] = []
    for c_art in cand_arts:
        evs = _extract_all(c_art)
        active_fams = {r.invariant_family for r in evs if r.node_key not in graph.suppressed_invariants}
        if len(active_fams) >= 2:
            graph.ingest(c_art, evs)
            stored = list(graph.artifact_evidence[c_art.artifact_id].values())
        else:
            stored = []
            for rec in evs:
                if rec.node_key in graph.suppressed_invariants:
                    rec.suppressed_supernode = True
                stored.append(rec)
        verdict = disp_engine.evaluate_artifact(c_art, stored, total_benign=total_benign)
        tier_counts[verdict.tier] += 1
        if verdict.tier in (TIER_1_CONFIRMED_PHAAS_CAMPAIGN, TIER_2_HIGH_CONFIDENCE_KIT_CLUSTER):
            high_risk_singletons.append(verdict.to_dict() | {"artifact_id": c_art.artifact_id})

    clusters = graph.build_clusters()
    cluster_dicts: list[dict[str, Any]] = []
    for clu in clusters:
        verdict = disp_engine.evaluate_cluster(clu, total_benign=total_benign)
        cluster_dicts.append(
            {
                "cluster_id": clu.cluster_id,
                "artifact_ids": clu.artifact_ids,
                "lure_themes_observed": clu.lure_themes_observed,
                "stages_spanned": clu.stages_spanned,
                "core_invariants": clu.core_invariants,
                "proofs": [asdict(p) for p in clu.attribution_proofs],
                "disposition": verdict.to_dict(),
                "draft_yara_rule": clu.draft_yara_rule,
                "draft_sigma_rule": clu.draft_sigma_rule,
            }
        )

    summary: dict[str, Any] = {
        "candidate_source": str(candidate_path),
        "benign_baseline_source": benign_source,
        "benign_count": len(benign_arts),
        "candidates_evaluated": len(cand_arts),
        "multi_family_candidates": len(graph.artifacts),
        "clusters_discovered": len(cluster_dicts),
        "clustered_candidates": sum(len(c["artifact_ids"]) for c in cluster_dicts),
        "tier_breakdown": dict(tier_counts),
        "suppressed_supernodes": list(graph.suppressed_invariants.values()),
        "clusters": cluster_dicts,
        "high_risk_singletons": high_risk_singletons,
    }

    if export_json is not None:
        export_json.parent.mkdir(parents=True, exist_ok=True)
        export_json.write_text(json.dumps(summary, indent=2), encoding="utf-8")
    if out_dossier is not None:
        out_dossier.parent.mkdir(parents=True, exist_ok=True)
        out_dossier.write_text(render_shadow_dossier_html(summary), encoding="utf-8")

    return summary
