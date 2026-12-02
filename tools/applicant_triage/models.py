"""Canonical data contract and TOML policy loader for applicant triage."""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from pathlib import Path
import tomllib
from typing import Any

DEFAULT_POLICY_PATH = Path(__file__).with_name("policy.toml")
_REQUIRED_SECTIONS = ("thresholds", "overrides", "graph", "family_weight_caps", "weights")


class SignalFamily(str, Enum):
    """Independent evidence domains used to prevent upstream double-counting."""
    NETWORK = "network"
    TELECOM = "telecom"
    EMAIL_DOMAIN = "email_domain"
    IDENTITY_DOC = "identity_doc"
    CROSS_BATCH_GRAPH = "cross_batch_graph"
    OPPORTUNISTIC_OSINT = "opportunistic_osint"
    UPSTREAM_CONTEXT = "upstream_context"


class SignalStatus(str, Enum):
    """Separates confirmed safety from coverage gaps and harmlessly absent fields."""
    HIT = "HIT"
    CLEAR = "CLEAR"
    COVERAGE_GAP = "COVERAGE_GAP"
    ABSENT_OK = "ABSENT_OK"
    TIME_WASTER = "TIME_WASTER"


class Specificity(str, Enum):
    HIGH = "HIGH"
    LOW = "LOW"


class OperationalVerdict(str, Enum):
    AUTO_CRITICAL = "AUTO_CRITICAL"
    AUTO_SAFE = "AUTO_SAFE"
    PASS_UNVERIFIED = "PASS_UNVERIFIED"
    AUTO_TIME_WASTER = "AUTO_TIME_WASTER"
    ESCALATE_HUMAN = "ESCALATE_HUMAN"


class LeanDirection(str, Enum):
    CRITICAL = "LEAN_CRITICAL"
    SAFE = "LEAN_SAFE"
    TIME_WASTER = "LEAN_TIME_WASTER"
    NONE = "NONE"


class TrainingEligibility(str, Enum):
    """Separates recruiting flow action from ML retraining eligibility to prevent label poisoning."""
    ELIGIBLE_CRITICAL = "ELIGIBLE_CRITICAL"
    ELIGIBLE_SAFE = "ELIGIBLE_SAFE"
    ELIGIBLE_TIME_WASTER = "ELIGIBLE_TIME_WASTER"
    ABSTAIN_COVERAGE_GAP = "ABSTAIN_COVERAGE_GAP"
    ABSTAIN_AMBIGUOUS = "ABSTAIN_AMBIGUOUS"


@dataclass(frozen=True)
class ApplicationRecord:
    """Normalized ATS application payload and upstream alert flags."""
    app_id: str
    tenant: str
    candidate_id: str
    req_id: str
    req_title: str
    full_name: str
    email: str
    phone: str
    submitted_at: str
    ats_stage: str
    possible_hire: bool = False
    ip_address: str = ""
    linkedin_url: str = ""
    github_url: str = ""
    resume_text: str = ""
    upstream_flags: dict[str, bool] = field(default_factory=dict)
    shared_30d_flags: dict[str, bool] = field(default_factory=dict)


@dataclass(frozen=True)
class SignalResult:
    """Deterministic check outcome anchored by a stable evidence ID for citation locking."""
    evidence_id: str
    check_name: str
    family: SignalFamily
    status: SignalStatus
    specificity: Specificity
    weight: int
    summary: str
    raw_details: dict[str, Any] = field(default_factory=dict)


@dataclass(frozen=True)
class DualDisposition:
    """Combined operational triage verdict and ML ground-truth eligibility."""
    app_id: str
    verdict: OperationalVerdict
    lean: LeanDirection
    training_eligibility: TrainingEligibility
    possible_hire_escalated: bool
    total_risk_score: int
    time_waster_score: int
    distinct_hit_families: tuple[SignalFamily, ...]
    coverage_gaps: tuple[str, ...]
    evidence_ids: tuple[str, ...]
    rationale: str


@dataclass(frozen=True)
class PolicyConfig:
    """Validated policy thresholds, overrides, graph bounds, and weights."""
    thresholds: dict[str, int]
    overrides: dict[str, bool]
    graph: dict[str, Any]
    family_weight_caps: dict[SignalFamily, int]
    weights: dict[str, int]


def load_policy(path: Path | str | None = None) -> PolicyConfig:
    """Load policy.toml and enforce explicit weight caps for every SignalFamily."""
    policy_path = DEFAULT_POLICY_PATH if path is None else Path(path)
    raw = tomllib.loads(policy_path.read_text(encoding="utf-8"))
    missing = [section for section in _REQUIRED_SECTIONS if section not in raw]
    if missing:
        raise ValueError(f"Policy missing required section(s): {', '.join(missing)}")

    caps: dict[SignalFamily, int] = {}
    for key, val in raw["family_weight_caps"].items():
        try:
            family = SignalFamily(key)
        except ValueError as exc:
            raise ValueError(f"Unknown SignalFamily in family_weight_caps: {key!r}") from exc
        caps[family] = int(val)

    missing_caps = [family.value for family in SignalFamily if family not in caps]
    if missing_caps:
        raise ValueError(f"Missing family_weight_caps entry for: {', '.join(missing_caps)}")

    return PolicyConfig(
        thresholds={k: int(v) for k, v in raw["thresholds"].items()},
        overrides={k: bool(v) for k, v in raw["overrides"].items()},
        graph=dict(raw["graph"]),
        family_weight_caps=caps,
        weights={k: int(v) for k, v in raw["weights"].items()},
    )
