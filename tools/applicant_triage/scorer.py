"""Deterministic Dual-Disposition scoring engine for applicant triage."""

from __future__ import annotations

from tools.applicant_triage.models import (
    ApplicationRecord,
    DualDisposition,
    LeanDirection,
    OperationalVerdict,
    PolicyConfig,
    SignalFamily,
    SignalResult,
    SignalStatus,
    TrainingEligibility,
)


def _cap_family_scores(
    signals: list[SignalResult],
    policy: PolicyConfig,
) -> dict[SignalFamily, int]:
    """Sum HIT weights per SignalFamily and enforce policy caps to stop double-counting."""
    raw_by_family: dict[SignalFamily, int] = {}
    for sig in signals:
        if sig.status == SignalStatus.HIT:
            raw_by_family[sig.family] = raw_by_family.get(sig.family, 0) + max(0, sig.weight)

    return {
        family: min(raw_score, policy.family_weight_caps[family])
        for family, raw_score in raw_by_family.items()
    }


def score_application(
    app: ApplicationRecord,
    signals: list[SignalResult],
    policy: PolicyConfig,
) -> DualDisposition:
    """Compute operational verdict and ML training eligibility from deterministic signals."""
    # Fail closed: an uninspected application (possible pipeline failure) must alert a human and never hit AUTO_SAFE or ML training.
    if not signals:
        return DualDisposition(
            app_id=app.app_id,
            verdict=OperationalVerdict.ESCALATE_HUMAN,
            lean=LeanDirection.NONE,
            training_eligibility=TrainingEligibility.ABSTAIN_COVERAGE_GAP,
            possible_hire_escalated=False,
            total_risk_score=0,
            time_waster_score=0,
            distinct_hit_families=(),
            coverage_gaps=("pipeline:no_signals_evaluated",),
            evidence_ids=(),
            rationale="No signals evaluated (possible pipeline failure); failing closed to ESCALATE_HUMAN / ABSTAIN_COVERAGE_GAP.",
        )

    evidence_ids = tuple(sig.evidence_id for sig in signals)
    capped_scores = _cap_family_scores(signals, policy)
    total_risk_score = sum(capped_scores.values())
    # Only families contributing >0 after capping (excluding UPSTREAM_CONTEXT=0) count as independent hits.
    distinct_hit_families = tuple(
        family for family in SignalFamily if capped_scores.get(family, 0) > 0
    )
    time_waster_score = sum(
        max(0, sig.weight) for sig in signals if sig.status == SignalStatus.TIME_WASTER
    )
    coverage_gaps = tuple(
        dict.fromkeys(
            f"{sig.family.value}:{sig.check_name}"
            for sig in signals
            if sig.status == SignalStatus.COVERAGE_GAP
        )
    )

    thresholds = policy.thresholds
    overrides = policy.overrides
    auto_crit_score = thresholds["auto_critical_min_score"]
    auto_crit_families = thresholds["auto_critical_min_families"]
    lean_crit_score = thresholds["lean_critical_min_score"]
    auto_tw_score = thresholds["auto_time_waster_min_score"]
    auto_safe_max = thresholds["auto_safe_max_score"]

    def _build(
        verdict: OperationalVerdict,
        lean: LeanDirection,
        training: TrainingEligibility,
        possible_hire_escalated: bool,
        rationale: str,
    ) -> DualDisposition:
        return DualDisposition(
            app_id=app.app_id,
            verdict=verdict,
            lean=lean,
            training_eligibility=training,
            possible_hire_escalated=possible_hire_escalated,
            total_risk_score=total_risk_score,
            time_waster_score=time_waster_score,
            distinct_hit_families=distinct_hit_families,
            coverage_gaps=coverage_gaps,
            evidence_ids=evidence_ids,
            rationale=rationale,
        )

    meets_auto_crit = (
        total_risk_score >= auto_crit_score
        and len(distinct_hit_families) >= auto_crit_families
    )

    # Option 2A: late-stage possible_hire candidates with any risk hit require human briefing first.
    if app.possible_hire and overrides["escalate_possible_hire_on_any_risk"] and total_risk_score > auto_safe_max:
        lean = LeanDirection.CRITICAL if total_risk_score >= lean_crit_score else LeanDirection.SAFE
        note = " (otherwise met AUTO_CRITICAL thresholds)" if meets_auto_crit else ""
        return _build(
            OperationalVerdict.ESCALATE_HUMAN,
            lean,
            TrainingEligibility.ABSTAIN_AMBIGUOUS,
            True,
            f"Late-stage possible_hire override forced human review on risk score {total_risk_score}{note}.",
        )

    if meets_auto_crit:
        return _build(
            OperationalVerdict.AUTO_CRITICAL,
            LeanDirection.NONE,
            TrainingEligibility.ELIGIBLE_CRITICAL,
            False,
            f"Risk score {total_risk_score} across {len(distinct_hit_families)} independent families meets AUTO_CRITICAL thresholds.",
        )

    if total_risk_score >= lean_crit_score:
        return _build(
            OperationalVerdict.ESCALATE_HUMAN,
            LeanDirection.CRITICAL,
            TrainingEligibility.ABSTAIN_AMBIGUOUS,
            False,
            f"Risk score {total_risk_score} across {len(distinct_hit_families)} family/families meets LEAN_CRITICAL threshold.",
        )

    # Option 1A: low single-signal noise escalates as LEAN_SAFE while abstaining from ML training.
    if total_risk_score > auto_safe_max:
        return _build(
            OperationalVerdict.ESCALATE_HUMAN,
            LeanDirection.SAFE,
            TrainingEligibility.ABSTAIN_AMBIGUOUS,
            False,
            f"Low risk score ({total_risk_score}) escalated with LEAN_SAFE to prevent ML training pollution.",
        )

    if time_waster_score > 0:
        if app.possible_hire:
            return _build(
                OperationalVerdict.ESCALATE_HUMAN,
                LeanDirection.TIME_WASTER,
                TrainingEligibility.ABSTAIN_AMBIGUOUS,
                True,
                f"Late-stage possible_hire with time-waster score {time_waster_score} routed to human review.",
            )
        if time_waster_score >= auto_tw_score:
            return _build(
                OperationalVerdict.AUTO_TIME_WASTER,
                LeanDirection.NONE,
                TrainingEligibility.ELIGIBLE_TIME_WASTER,
                False,
                f"Time-waster score {time_waster_score} with zero threat risk meets AUTO_TIME_WASTER.",
            )
        return _build(
            OperationalVerdict.ESCALATE_HUMAN,
            LeanDirection.TIME_WASTER,
            TrainingEligibility.ABSTAIN_AMBIGUOUS,
            False,
            f"Partial time-waster score ({time_waster_score}) below auto threshold; escalated with LEAN_TIME_WASTER.",
        )

    if coverage_gaps and overrides["require_full_coverage_for_auto_safe"]:
        if app.possible_hire and overrides["escalate_possible_hire_on_coverage_gap"]:
            return _build(
                OperationalVerdict.ESCALATE_HUMAN,
                LeanDirection.SAFE,
                TrainingEligibility.ABSTAIN_COVERAGE_GAP,
                True,
                "Late-stage possible_hire with verification coverage gap routed to human review.",
            )
        return _build(
            OperationalVerdict.PASS_UNVERIFIED,
            LeanDirection.NONE,
            TrainingEligibility.ABSTAIN_COVERAGE_GAP,
            False,
            f"Zero adverse findings, but coverage gap(s) block AUTO_SAFE: {', '.join(coverage_gaps)}.",
        )

    return _build(
        OperationalVerdict.AUTO_SAFE,
        LeanDirection.NONE,
        TrainingEligibility.ELIGIBLE_SAFE,
        False,
        "Full verification coverage with zero adverse or time-waster findings.",
    )
