"""Unit tests for the deterministic Dual-Disposition scorer."""

from __future__ import annotations

import unittest

from tools.applicant_triage.models import (
    ApplicationRecord,
    LeanDirection,
    OperationalVerdict,
    SignalFamily,
    SignalResult,
    SignalStatus,
    Specificity,
    TrainingEligibility,
    load_policy,
)
from tools.applicant_triage.scorer import score_application


def _make_app(possible_hire: bool = False) -> ApplicationRecord:
    return ApplicationRecord(
        app_id="APP-001",
        tenant="tenant-a",
        candidate_id="CAND-101",
        req_id="REQ-42",
        req_title="Backend Engineer",
        full_name="Alex Rivera",
        email="alex@example.com",
        phone="+12065550101",
        submitted_at="2026-11-28T12:00:00Z",
        ats_stage="onsite" if possible_hire else "applied",
        possible_hire=possible_hire,
    )


def _sig(
    eid: str,
    check_name: str,
    family: SignalFamily,
    status: SignalStatus,
    weight: int = 0,
    specificity: Specificity = Specificity.HIGH,
) -> SignalResult:
    return SignalResult(
        evidence_id=eid,
        check_name=check_name,
        family=family,
        status=status,
        specificity=specificity,
        weight=weight,
        summary=f"{check_name}:{status.value}",
    )


class ApplicantTriageScorerTests(unittest.TestCase):
    def setUp(self) -> None:
        self.policy = load_policy()

    def test_auto_critical_requires_two_distinct_families_and_min_score(self) -> None:
        signals = [
            _sig("EV-1", "known_bad_phone", SignalFamily.TELECOM, SignalStatus.HIT, 45),
            _sig("EV-2", "throwaway_domain", SignalFamily.EMAIL_DOMAIN, SignalStatus.HIT, 30),
        ]
        disp = score_application(_make_app(), signals, self.policy)
        self.assertEqual(disp.verdict, OperationalVerdict.AUTO_CRITICAL)
        self.assertEqual(disp.lean, LeanDirection.NONE)
        self.assertEqual(disp.training_eligibility, TrainingEligibility.ELIGIBLE_CRITICAL)
        self.assertEqual(disp.total_risk_score, 75)
        self.assertEqual(
            disp.distinct_hit_families,
            (SignalFamily.TELECOM, SignalFamily.EMAIL_DOMAIN),
        )
        self.assertFalse(disp.possible_hire_escalated)

    def test_family_cap_stops_single_domain_network_snowball(self) -> None:
        signals = [
            _sig("EV-1", "known_bad_ip", SignalFamily.NETWORK, SignalStatus.HIT, 20, Specificity.LOW),
            _sig("EV-2", "astrill_vpn", SignalFamily.NETWORK, SignalStatus.HIT, 20, Specificity.LOW),
            _sig("EV-3", "multi_vpn", SignalFamily.NETWORK, SignalStatus.HIT, 15, Specificity.LOW),
            _sig("EV-4", "tor_exit", SignalFamily.NETWORK, SignalStatus.HIT, 25, Specificity.LOW),
        ]
        disp = score_application(_make_app(), signals, self.policy)
        # Raw network total is 80, capped at network=30, keeping it out of AUTO_CRITICAL/LEAN_CRITICAL.
        self.assertEqual(disp.total_risk_score, 30)
        self.assertEqual(disp.distinct_hit_families, (SignalFamily.NETWORK,))
        self.assertEqual(disp.verdict, OperationalVerdict.ESCALATE_HUMAN)
        self.assertEqual(disp.lean, LeanDirection.SAFE)
        self.assertEqual(disp.training_eligibility, TrainingEligibility.ABSTAIN_AMBIGUOUS)

    def test_upstream_context_capped_at_zero_and_not_counted_as_hit_family(self) -> None:
        signals = [
            _sig("EV-1", "known_bad_phone", SignalFamily.TELECOM, SignalStatus.HIT, 45),
            _sig(
                "EV-2",
                "multiple_suspicious_signals",
                SignalFamily.UPSTREAM_CONTEXT,
                SignalStatus.HIT,
                50,
            ),
        ]
        disp = score_application(_make_app(), signals, self.policy)
        self.assertEqual(disp.total_risk_score, 45)
        self.assertEqual(disp.distinct_hit_families, (SignalFamily.TELECOM,))
        self.assertEqual(disp.verdict, OperationalVerdict.ESCALATE_HUMAN)
        self.assertEqual(disp.lean, LeanDirection.CRITICAL)
        self.assertEqual(disp.training_eligibility, TrainingEligibility.ABSTAIN_AMBIGUOUS)
        self.assertEqual(disp.evidence_ids, ("EV-1", "EV-2"))

    def test_low_single_signal_noise_escalates_lean_safe_option_1a(self) -> None:
        signals = [
            _sig("EV-1", "multi_vpn", SignalFamily.NETWORK, SignalStatus.HIT, 15, Specificity.LOW),
            _sig("EV-2", "phone_coverage", SignalFamily.TELECOM, SignalStatus.CLEAR, 0),
        ]
        disp = score_application(_make_app(), signals, self.policy)
        self.assertEqual(disp.total_risk_score, 15)
        self.assertEqual(disp.verdict, OperationalVerdict.ESCALATE_HUMAN)
        self.assertEqual(disp.lean, LeanDirection.SAFE)
        self.assertEqual(disp.training_eligibility, TrainingEligibility.ABSTAIN_AMBIGUOUS)
        self.assertFalse(disp.possible_hire_escalated)

    def test_possible_hire_overrides_auto_critical_option_2a(self) -> None:
        signals = [
            _sig("EV-1", "known_bad_phone", SignalFamily.TELECOM, SignalStatus.HIT, 45),
            _sig("EV-2", "throwaway_domain", SignalFamily.EMAIL_DOMAIN, SignalStatus.HIT, 30),
        ]
        disp = score_application(_make_app(possible_hire=True), signals, self.policy)
        self.assertEqual(disp.total_risk_score, 75)
        self.assertEqual(disp.verdict, OperationalVerdict.ESCALATE_HUMAN)
        self.assertEqual(disp.lean, LeanDirection.CRITICAL)
        self.assertEqual(disp.training_eligibility, TrainingEligibility.ABSTAIN_AMBIGUOUS)
        self.assertTrue(disp.possible_hire_escalated)
        self.assertIn("AUTO_CRITICAL", disp.rationale)

    def test_possible_hire_with_low_risk_escalates_lean_safe(self) -> None:
        signals = [
            _sig("EV-1", "multi_vpn", SignalFamily.NETWORK, SignalStatus.HIT, 15, Specificity.LOW),
        ]
        disp = score_application(_make_app(possible_hire=True), signals, self.policy)
        self.assertEqual(disp.verdict, OperationalVerdict.ESCALATE_HUMAN)
        self.assertEqual(disp.lean, LeanDirection.SAFE)
        self.assertEqual(disp.training_eligibility, TrainingEligibility.ABSTAIN_AMBIGUOUS)
        self.assertTrue(disp.possible_hire_escalated)

    def test_coverage_gap_blocks_auto_safe_and_abstains_ml(self) -> None:
        signals = [
            _sig("EV-1", "phone_coverage", SignalFamily.TELECOM, SignalStatus.COVERAGE_GAP, 0),
            _sig("EV-2", "email_mx", SignalFamily.EMAIL_DOMAIN, SignalStatus.CLEAR, 0),
        ]
        disp = score_application(_make_app(), signals, self.policy)
        self.assertEqual(disp.verdict, OperationalVerdict.PASS_UNVERIFIED)
        self.assertEqual(disp.lean, LeanDirection.NONE)
        self.assertEqual(disp.training_eligibility, TrainingEligibility.ABSTAIN_COVERAGE_GAP)
        self.assertEqual(disp.coverage_gaps, ("telecom:phone_coverage",))

    def test_absent_ok_does_not_block_auto_safe(self) -> None:
        signals = [
            _sig("EV-1", "phone_coverage", SignalFamily.TELECOM, SignalStatus.CLEAR, 0),
            _sig("EV-2", "email_mx", SignalFamily.EMAIL_DOMAIN, SignalStatus.CLEAR, 0),
            _sig("EV-3", "github_forensics", SignalFamily.OPPORTUNISTIC_OSINT, SignalStatus.ABSENT_OK, 0),
        ]
        disp = score_application(_make_app(), signals, self.policy)
        self.assertEqual(disp.verdict, OperationalVerdict.AUTO_SAFE)
        self.assertEqual(disp.lean, LeanDirection.NONE)
        self.assertEqual(disp.training_eligibility, TrainingEligibility.ELIGIBLE_SAFE)
        self.assertEqual(disp.coverage_gaps, ())

    def test_time_waster_branches(self) -> None:
        clean_tw = score_application(
            _make_app(),
            [_sig("EV-1", "mass_apply_spam", SignalFamily.IDENTITY_DOC, SignalStatus.TIME_WASTER, 45)],
            self.policy,
        )
        self.assertEqual(clean_tw.verdict, OperationalVerdict.AUTO_TIME_WASTER)
        self.assertEqual(clean_tw.lean, LeanDirection.NONE)
        self.assertEqual(clean_tw.training_eligibility, TrainingEligibility.ELIGIBLE_TIME_WASTER)
        self.assertFalse(clean_tw.possible_hire_escalated)

        ph_tw = score_application(
            _make_app(possible_hire=True),
            [_sig("EV-1", "mass_apply_spam", SignalFamily.IDENTITY_DOC, SignalStatus.TIME_WASTER, 45)],
            self.policy,
        )
        self.assertEqual(ph_tw.verdict, OperationalVerdict.ESCALATE_HUMAN)
        self.assertEqual(ph_tw.lean, LeanDirection.TIME_WASTER)
        self.assertEqual(ph_tw.training_eligibility, TrainingEligibility.ABSTAIN_AMBIGUOUS)
        self.assertTrue(ph_tw.possible_hire_escalated)

        partial_tw = score_application(
            _make_app(),
            [_sig("EV-1", "low_effort_resume", SignalFamily.IDENTITY_DOC, SignalStatus.TIME_WASTER, 20)],
            self.policy,
        )
        self.assertEqual(partial_tw.verdict, OperationalVerdict.ESCALATE_HUMAN)
        self.assertEqual(partial_tw.lean, LeanDirection.TIME_WASTER)
        self.assertEqual(partial_tw.training_eligibility, TrainingEligibility.ABSTAIN_AMBIGUOUS)
        self.assertFalse(partial_tw.possible_hire_escalated)

        mixed_risk_tw = score_application(
            _make_app(),
            [
                _sig("EV-1", "known_bad_ip", SignalFamily.NETWORK, SignalStatus.HIT, 20, Specificity.LOW),
                _sig("EV-2", "mass_apply_spam", SignalFamily.IDENTITY_DOC, SignalStatus.TIME_WASTER, 45),
            ],
            self.policy,
        )
        self.assertEqual(mixed_risk_tw.verdict, OperationalVerdict.ESCALATE_HUMAN)
        self.assertEqual(mixed_risk_tw.lean, LeanDirection.SAFE)
        self.assertEqual(mixed_risk_tw.total_risk_score, 20)
        self.assertEqual(mixed_risk_tw.time_waster_score, 45)

    def test_empty_signals_fails_closed_to_escalate_human(self) -> None:
        disp = score_application(_make_app(), [], self.policy)
        self.assertEqual(disp.verdict, OperationalVerdict.ESCALATE_HUMAN)
        self.assertEqual(disp.lean, LeanDirection.NONE)
        self.assertEqual(disp.training_eligibility, TrainingEligibility.ABSTAIN_COVERAGE_GAP)
        self.assertEqual(disp.coverage_gaps, ("pipeline:no_signals_evaluated",))
        self.assertEqual(disp.evidence_ids, ())


if __name__ == "__main__":
    unittest.main()
