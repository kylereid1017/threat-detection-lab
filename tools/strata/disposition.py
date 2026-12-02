"""Multi-tier disposition engine, empirical LLR, Wilson bounds & counterfactual robustness."""

from __future__ import annotations

import math
from collections import Counter, defaultdict
from dataclasses import asdict, dataclass
from typing import Any

from tools.strata.bipartite_graph import CampaignCluster
from tools.strata.models import ArtifactRecord, EvidenceRecord

TIER_1_CONFIRMED_PHAAS_CAMPAIGN = "TIER_1_CONFIRMED_PHAAS_CAMPAIGN"
TIER_2_HIGH_CONFIDENCE_KIT_CLUSTER = "TIER_2_HIGH_CONFIDENCE_KIT_CLUSTER"
TIER_3_STRUCTURAL_ANOMALY_HOLD = "TIER_3_STRUCTURAL_ANOMALY_HOLD"
TIER_4_BENIGN_SUPPRESSED = "TIER_4_BENIGN_SUPPRESSED"

TIER_ACTIONS: dict[str, str] = {
    TIER_1_CONFIRMED_PHAAS_CAMPAIGN: "AUTO_INTERDICT_AND_PUBLISH_RULE",
    TIER_2_HIGH_CONFIDENCE_KIT_CLUSTER: "QUARANTINE_AND_KIT_DIFF_ALERT",
    TIER_3_STRUCTURAL_ANOMALY_HOLD: "SANDBOX_DEEP_INSPECT_OR_HOLD",
    TIER_4_BENIGN_SUPPRESSED: "ALLOW_NORMAL_DELIVERY",
}


@dataclass(frozen=True)
class CounterfactualRobustness:
    """Minimum number of independent invariant families an attacker must break to evade."""

    families_to_break_tier1: int
    families_to_break_tier2: int
    minimal_evasion_families: list[str]
    explanation: str


@dataclass(frozen=True)
class DispositionVerdict:
    """Auditable disposition output with Wilson bounds, LLR, entropy, and evasion cost."""

    target_id: str
    target_kind: str
    tier: str
    recommended_action: str
    benign_llr: float
    wilson_fp_upper_bound: float
    family_entropy_bits: float
    active_families: list[str]
    stages_covered: list[str]
    has_auth_paradox: bool
    suppressed_supernodes_count: int
    counterfactual: CounterfactualRobustness
    rationale: str

    def to_dict(self) -> dict[str, Any]:
        """Serialize verdict as a JSON-safe dictionary."""
        return asdict(self)


def wilson_upper_bound(df: int, n_total: int, z: float = 1.96) -> float:
    """Compute the one-sided Wilson score 95% upper bound on benign prevalence."""
    n = max(1, int(n_total))
    k = max(0, min(int(df), n))
    p_hat = k / n
    z2 = z * z
    denom = 1.0 + z2 / n
    center = p_hat + z2 / (2.0 * n)
    rad = z * math.sqrt((p_hat * (1.0 - p_hat)) / n + z2 / (4.0 * n * n))
    return min(1.0, (center + rad) / denom)


def compute_family_entropy(family_counts: dict[str, int]) -> float:
    """Compute Shannon entropy (bits) over active invariant family counts."""
    total = sum(family_counts.values())
    if total <= 0:
        return 0.0
    entropy = 0.0
    for count in family_counts.values():
        if count > 0:
            p = count / total
            entropy -= p * math.log2(p)
    return round(entropy, 4)


def _infer_stage_from_invariant(invariant_id: str) -> str:
    if invariant_id.startswith("INV_POSTAUTH_LLM_"):
        return "stage_5_post_auth_automation"
    if invariant_id.startswith("INV_POSTAUTH_"):
        return "stage_4_token_lifecycle"
    if invariant_id.startswith(("INV_AUTH_FLOW_", "INV_SINK_", "INV_PANEL_")):
        return "stage_3_harvester_sink"
    if invariant_id.startswith(("INV_GATE_", "INV_WEB_", "INV_SVG_", "INV_OAUTH_")):
        return "stage_2_gate_cloaking"
    return "stage_1_delivery"


class DispositionEngine:
    """Quantitative multi-axis disposition and counterfactual robustness evaluator."""

    def __init__(self, kit_prior_emission: float = 0.25) -> None:
        self.kit_prior_emission = kit_prior_emission

    def _score_families(
        self,
        items: list[tuple[str, str, float]],
        total_benign: int,
    ) -> tuple[dict[str, float], dict[str, int]]:
        """Group evidence by family and compute per-family LLR against Wilson upper bound."""
        family_min_u: dict[str, float] = {}
        family_counts: dict[str, int] = Counter()

        for family, _inv_id, benign_prev in items:
            family_counts[family] += 1
            df_est = round(max(0.0, benign_prev) * max(1, total_benign))
            u_val = wilson_upper_bound(df_est, max(1, total_benign))
            if family not in family_min_u or u_val < family_min_u[family]:
                family_min_u[family] = u_val

        family_llrs: dict[str, float] = {}
        for fam, u_val in family_min_u.items():
            # Conservative floor avoids division issues; cap LLR contribution cleanly
            llr = math.log(max(self.kit_prior_emission, 1e-6) / max(u_val, 1e-6))
            family_llrs[fam] = max(0.0, llr)

        return family_llrs, dict(family_counts)

    def _compute_counterfactual(
        self,
        family_llrs: dict[str, float],
        *,
        tier1_min_families: int,
        tier1_min_llr: float,
        tier2_min_families: int = 2,
        tier2_min_llr: float = 9.0,
    ) -> CounterfactualRobustness:
        ranked = sorted(family_llrs.items(), key=lambda kv: (-kv[1], kv[0]))
        total_fams = len(ranked)
        total_llr = sum(v for _, v in ranked)

        def _steps_to_drop(min_fams: int, min_llr: float) -> tuple[int, list[str]]:
            if total_fams < min_fams or total_llr < min_llr:
                return 0, []
            rem_fams = total_fams
            rem_llr = total_llr
            dropped: list[str] = []
            for fam, contrib in ranked:
                dropped.append(fam)
                rem_fams -= 1
                rem_llr -= contrib
                if rem_fams < min_fams or rem_llr < min_llr:
                    return len(dropped), dropped
            return len(dropped), dropped

        t1_steps, _ = _steps_to_drop(tier1_min_families, tier1_min_llr)
        t2_steps, t2_fams = _steps_to_drop(tier2_min_families, tier2_min_llr)

        if t2_steps > 0:
            explanation = (
                f"Attacker must simultaneously alter {t2_steps} independent invariant family/families "
                f"({', '.join(t2_fams)}) to drop below Tier 2 quarantine/clustering."
            )
        elif total_fams > 0:
            explanation = "Single-family signal only (below Tier 2 multi-family threshold); zero families need evasion to avoid clustering."
        else:
            explanation = "No non-suppressed invariants remain after benign calibration."

        return CounterfactualRobustness(
            families_to_break_tier1=t1_steps,
            families_to_break_tier2=t2_steps,
            minimal_evasion_families=t2_fams,
            explanation=explanation,
        )

    def evaluate_artifact(
        self,
        artifact: ArtifactRecord,
        records: list[EvidenceRecord],
        *,
        total_benign: int = 2750,
    ) -> DispositionVerdict:
        """Assign an auditable disposition tier to a single ArtifactRecord."""
        suppressed_count = sum(1 for r in records if r.suppressed_supernode)
        active = [r for r in records if not r.suppressed_supernode]
        if not active:
            cf = CounterfactualRobustness(0, 0, [], "No non-suppressed invariants observed.")
            return DispositionVerdict(
                target_id=artifact.artifact_id,
                target_kind="artifact",
                tier=TIER_4_BENIGN_SUPPRESSED,
                recommended_action=TIER_ACTIONS[TIER_4_BENIGN_SUPPRESSED],
                benign_llr=0.0,
                wilson_fp_upper_bound=1.0,
                family_entropy_bits=0.0,
                active_families=[],
                stages_covered=[],
                has_auth_paradox=False,
                suppressed_supernodes_count=suppressed_count,
                counterfactual=cf,
                rationale=(
                    f"All {suppressed_count} observed signals were suppressed as benign supernodes "
                    f"(or no structural invariants fired)."
                ),
            )

        items = [(r.invariant_family, r.invariant_id, r.benign_prevalence) for r in active]
        family_llrs, family_counts = self._score_families(items, total_benign)
        total_llr = round(sum(family_llrs.values()), 4)
        stages = sorted({r.stage for r in active})
        active_fams = sorted(family_llrs)
        entropy_bits = compute_family_entropy(family_counts)
        has_paradox = any(r.invariant_id == "INV_AUTH_RELAY_SERIALIZER_PARADOX" for r in active)

        # Conservative independent-family joint Wilson upper bound
        joint_fp = 1.0
        fam_min_u: dict[str, float] = {}
        for r in active:
            df_est = round(max(0.0, r.benign_prevalence) * max(1, total_benign))
            u_val = wilson_upper_bound(df_est, max(1, total_benign))
            if r.invariant_family not in fam_min_u or u_val < fam_min_u[r.invariant_family]:
                fam_min_u[r.invariant_family] = u_val
        for u_val in fam_min_u.values():
            joint_fp *= u_val

        # High-specificity invariants go beyond passive HTML structure + unverified boundary/anchor syntax
        passive_only_ids = {
            "INV_DOM_TAG_PAIR_SKELETON",
            "INV_MIME_BOUNDARY_GRAMMAR",
            "INV_GATE_FRAGMENT_ACTIVATION_KEY",
        }
        has_high_specificity = any(r.invariant_id not in passive_only_ids for r in active)

        if (len(active_fams) >= 4 and len(stages) >= 2 and total_llr >= 18.0) or (
            len(active_fams) >= 5 and total_llr >= 22.0
        ):
            tier = TIER_1_CONFIRMED_PHAAS_CAMPAIGN
        elif (len(active_fams) >= 3 and total_llr >= 13.5) or (
            len(active_fams) >= 2 and total_llr >= 10.2 and has_high_specificity
        ):
            tier = TIER_2_HIGH_CONFIDENCE_KIT_CLUSTER
        else:
            tier = TIER_3_STRUCTURAL_ANOMALY_HOLD

        cf = self._compute_counterfactual(
            family_llrs,
            tier1_min_families=4,
            tier1_min_llr=18.0,
            tier2_min_families=2,
            tier2_min_llr=10.2,
        )
        rationale = (
            f"{len(active_fams)} non-suppressed family/families across {len(stages)} kill-chain stage(s), "
            f"LLR={total_llr:.2f}, H={entropy_bits:.2f} bits, joint Wilson UB={joint_fp:.2e}."
        )
        return DispositionVerdict(
            target_id=artifact.artifact_id,
            target_kind="artifact",
            tier=tier,
            recommended_action=TIER_ACTIONS[tier],
            benign_llr=total_llr,
            wilson_fp_upper_bound=joint_fp,
            family_entropy_bits=entropy_bits,
            active_families=active_fams,
            stages_covered=stages,
            has_auth_paradox=has_paradox,
            suppressed_supernodes_count=suppressed_count,
            counterfactual=cf,
            rationale=rationale,
        )

    def evaluate_cluster(
        self,
        cluster: CampaignCluster,
        *,
        total_benign: int = 2750,
    ) -> DispositionVerdict:
        """Assign an auditable disposition tier to a clustered CampaignCluster."""
        core = cluster.core_invariants
        if not core:
            cf = CounterfactualRobustness(0, 0, [], "Cluster lacks shared non-suppressed core invariants.")
            return DispositionVerdict(
                target_id=cluster.cluster_id,
                target_kind="cluster",
                tier=TIER_4_BENIGN_SUPPRESSED,
                recommended_action=TIER_ACTIONS[TIER_4_BENIGN_SUPPRESSED],
                benign_llr=0.0,
                wilson_fp_upper_bound=1.0,
                family_entropy_bits=0.0,
                active_families=[],
                stages_covered=cluster.stages_spanned,
                has_auth_paradox=False,
                suppressed_supernodes_count=0,
                counterfactual=cf,
                rationale="Cluster has no shared core invariants.",
            )

        items = [
            (item["invariant_family"], item["invariant_id"], float(item.get("benign_prevalence", 0.0)))
            for item in core
        ]
        family_llrs, family_counts = self._score_families(items, total_benign)
        total_llr = round(sum(family_llrs.values()), 4)
        active_fams = sorted(family_llrs)
        entropy_bits = compute_family_entropy(family_counts)
        stages = cluster.stages_spanned or sorted({_infer_stage_from_invariant(i["invariant_id"]) for i in core})
        has_paradox = any(i["invariant_id"] == "INV_AUTH_RELAY_SERIALIZER_PARADOX" for i in core)

        joint_fp = 1.0
        fam_min_u: dict[str, float] = {}
        for fam, _inv_id, prev in items:
            df_est = round(max(0.0, prev) * max(1, total_benign))
            u_val = wilson_upper_bound(df_est, max(1, total_benign))
            if fam not in fam_min_u or u_val < fam_min_u[fam]:
                fam_min_u[fam] = u_val
        for u_val in fam_min_u.values():
            joint_fp *= u_val

        if (
            len(active_fams) >= 3
            and len(cluster.artifact_ids) >= 2
            and (len(stages) >= 2 or len(active_fams) >= 4)
            and total_llr >= 14.0
        ):
            tier = TIER_1_CONFIRMED_PHAAS_CAMPAIGN
        elif len(active_fams) >= 2 and len(cluster.artifact_ids) >= 2 and total_llr >= 9.0:
            tier = TIER_2_HIGH_CONFIDENCE_KIT_CLUSTER
        else:
            tier = TIER_3_STRUCTURAL_ANOMALY_HOLD

        cf = self._compute_counterfactual(
            family_llrs,
            tier1_min_families=3,
            tier1_min_llr=14.0,
            tier2_min_families=2,
            tier2_min_llr=9.0,
        )
        rationale = (
            f"{len(cluster.artifact_ids)} clustered artifacts linked across {len(active_fams)} families "
            f"({len(stages)} stages), LLR={total_llr:.2f}, H={entropy_bits:.2f} bits, "
            f"joint Wilson UB={joint_fp:.2e}."
        )
        return DispositionVerdict(
            target_id=cluster.cluster_id,
            target_kind="cluster",
            tier=tier,
            recommended_action=TIER_ACTIONS[tier],
            benign_llr=total_llr,
            wilson_fp_upper_bound=joint_fp,
            family_entropy_bits=entropy_bits,
            active_families=active_fams,
            stages_covered=stages,
            has_auth_paradox=has_paradox,
            suppressed_supernodes_count=0,
            counterfactual=cf,
            rationale=rationale,
        )
