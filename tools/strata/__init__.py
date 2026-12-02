"""Project STRATA: Structural, Transport, & Post-Auth Telemetry Attribution.

A standalone, glass-box attribution engine linking multi-stage PhaaS campaigns
across delivery engineering (LureDNA), gate/harvester cloaking (GateLens), and
post-compromise telemetry (GhostTrace) using an empirical rarity-weighted
bipartite graph with verifiable EvidenceRecord provenance.
"""

from tools.strata.acquire_modern_corpus import (
    acquire_modern_benign_mboxes,
    acquire_modern_mboxes,
    iter_mbox_messages,
)
from tools.strata.adapters import (
    FrontlineFlagAdapter,
    HMACPrivacyTokenizer,
    WarehouseBatchAdapter,
)
from tools.strata.bipartite_graph import (
    AttributionProof,
    BipartiteInvariantGraph,
    CampaignCluster,
    KitEvolutionDiff,
)
from tools.strata.bounded_ai import (
    ProposedJSInvariant,
    deobfuscate_string_array_js,
    verify_ai_proposals,
)
from tools.strata.disposition import (
    TIER_1_CONFIRMED_PHAAS_CAMPAIGN,
    TIER_2_HIGH_CONFIDENCE_KIT_CLUSTER,
    TIER_3_STRUCTURAL_ANOMALY_HOLD,
    TIER_4_BENIGN_SUPPRESSED,
    CounterfactualRobustness,
    DispositionEngine,
    DispositionVerdict,
    compute_family_entropy,
    wilson_upper_bound,
)
from tools.strata.gatelens import GateLensExtractor
from tools.strata.ghosttrace import GhostTraceExtractor
from tools.strata.luredna import LureDNAExtractor
from tools.strata.models import (
    COLLECTOR_VERSION,
    ArtifactRecord,
    EvidenceRecord,
    SecretLeakError,
    assert_no_raw_secrets,
    hash_secret,
    redact_secrets_in_excerpt,
)
from tools.strata.plugins import InvariantPluginRegistry, PluginSpec
from tools.strata.shadow import (
    load_shadow_inputs,
    render_shadow_dossier_html,
    run_shadow_batch,
)
from tools.strata.workbench import DEFAULT_WORKBENCH_PATH, build_workbench_html

__all__ = [
    "COLLECTOR_VERSION",
    "DEFAULT_WORKBENCH_PATH",
    "TIER_1_CONFIRMED_PHAAS_CAMPAIGN",
    "TIER_2_HIGH_CONFIDENCE_KIT_CLUSTER",
    "TIER_3_STRUCTURAL_ANOMALY_HOLD",
    "TIER_4_BENIGN_SUPPRESSED",
    "ArtifactRecord",
    "AttributionProof",
    "BipartiteInvariantGraph",
    "CampaignCluster",
    "CounterfactualRobustness",
    "DispositionEngine",
    "DispositionVerdict",
    "EvidenceRecord",
    "FrontlineFlagAdapter",
    "GateLensExtractor",
    "GhostTraceExtractor",
    "HMACPrivacyTokenizer",
    "InvariantPluginRegistry",
    "KitEvolutionDiff",
    "LureDNAExtractor",
    "PluginSpec",
    "ProposedJSInvariant",
    "SecretLeakError",
    "WarehouseBatchAdapter",
    "acquire_modern_benign_mboxes",
    "acquire_modern_mboxes",
    "assert_no_raw_secrets",
    "build_workbench_html",
    "compute_family_entropy",
    "deobfuscate_string_array_js",
    "hash_secret",
    "iter_mbox_messages",
    "load_shadow_inputs",
    "redact_secrets_in_excerpt",
    "render_shadow_dossier_html",
    "run_shadow_batch",
    "verify_ai_proposals",
    "wilson_upper_bound",
]
