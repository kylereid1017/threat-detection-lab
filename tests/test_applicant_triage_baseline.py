"""Unit and end-to-end integration tests for offline baseline checks."""

from __future__ import annotations

import unittest

from tools.applicant_triage.baseline_checks import (
    check_email_baseline,
    check_phone_coverage,
    check_profile_links,
    run_baseline_checks,
)
from tools.applicant_triage.models import (
    ApplicationRecord,
    LeanDirection,
    OperationalVerdict,
    SignalFamily,
    SignalStatus,
    TrainingEligibility,
    load_policy,
)
from tools.applicant_triage.scorer import score_application


def _make_app(**overrides: object) -> ApplicationRecord:
    base: dict[str, object] = {
        "app_id": "APP-100",
        "tenant": "tenant-a",
        "candidate_id": "CAND-100",
        "req_id": "REQ-10",
        "req_title": "Platform Engineer",
        "full_name": "Jordan Lee",
        "email": "jordan.lee@example.com",
        "phone": "+1-206-555-0101",
        "submitted_at": "2026-11-28T15:00:00Z",
        "ats_stage": "applied",
    }
    base.update(overrides)
    return ApplicationRecord(**base)  # type: ignore[arg-type]


class ApplicantTriageBaselineTests(unittest.TestCase):
    def setUp(self) -> None:
        self.policy = load_policy()

    def test_phone_coverage_us_canadian_uk_and_malformed(self) -> None:
        us = check_phone_coverage(_make_app(phone="+1 (206) 555-0101"))
        self.assertEqual(us.status, SignalStatus.CLEAR)
        self.assertEqual(us.raw_details["area_code"], "206")

        canada = check_phone_coverage(_make_app(phone="+1-416-555-0199"))
        self.assertEqual(canada.status, SignalStatus.COVERAGE_GAP)
        self.assertEqual(canada.raw_details["reason"], "non_us_nanp")
        self.assertEqual(canada.raw_details["area_code"], "416")

        caribbean = check_phone_coverage(_make_app(phone="+1-876-555-0144"))
        self.assertEqual(caribbean.status, SignalStatus.COVERAGE_GAP)
        self.assertEqual(caribbean.raw_details["reason"], "non_us_nanp")

        uk = check_phone_coverage(_make_app(phone="+44 20 7946 0958"))
        self.assertEqual(uk.status, SignalStatus.COVERAGE_GAP)
        self.assertEqual(uk.raw_details["reason"], "non_nanp_international")

        toll_free = check_phone_coverage(_make_app(phone="+1-800-555-0123"))
        self.assertEqual(toll_free.status, SignalStatus.COVERAGE_GAP)
        self.assertEqual(toll_free.raw_details["reason"], "toll_free_non_geographic")

        malformed = check_phone_coverage(_make_app(phone="123"))
        self.assertEqual(malformed.status, SignalStatus.COVERAGE_GAP)
        self.assertEqual(malformed.raw_details["reason"], "missing_or_malformed")

    def test_email_baseline_clean_disposable_subdomain_and_malformed(self) -> None:
        clean = check_email_baseline(_make_app(email="jordan@company.org"), self.policy)
        self.assertEqual(clean.status, SignalStatus.CLEAR)
        self.assertEqual(clean.weight, 0)

        disp = check_email_baseline(_make_app(email="burner@mailinator.com"), self.policy)
        self.assertEqual(disp.status, SignalStatus.HIT)
        self.assertEqual(disp.check_name, "offline_disposable_domain")
        self.assertEqual(disp.weight, 30)

        sub_disp = check_email_baseline(_make_app(email="user@sub.mailinator.com"), self.policy)
        self.assertEqual(sub_disp.status, SignalStatus.HIT)
        self.assertEqual(sub_disp.weight, 30)

        bad_fmt = check_email_baseline(_make_app(email="not-an-email"), self.policy)
        self.assertEqual(bad_fmt.status, SignalStatus.COVERAGE_GAP)

    def test_linkedin_resume_fallback_and_option_a_absent_ok(self) -> None:
        form_li, _ = check_profile_links(
            _make_app(linkedin_url="https://www.linkedin.com/in/jordan-lee")
        )
        self.assertEqual(form_li.status, SignalStatus.CLEAR)
        self.assertEqual(form_li.raw_details["source"], "form")

        resume_li, resume_gh = check_profile_links(
            _make_app(
                linkedin_url="",
                resume_text=(
                    "Work history... see https://linkedin.com/in/jlee-eng and "
                    "ignore https://github.com/login check https://github.com/jlee-dev."
                ),
            )
        )
        self.assertEqual(resume_li.status, SignalStatus.CLEAR)
        self.assertEqual(resume_li.raw_details["source"], "resume_text")
        self.assertEqual(resume_gh.status, SignalStatus.CLEAR)
        self.assertEqual(resume_gh.raw_details["url"], "https://github.com/jlee-dev")

        absent_li, absent_gh = check_profile_links(_make_app(linkedin_url="", github_url="", resume_text=""))
        self.assertEqual(absent_li.status, SignalStatus.ABSENT_OK)
        self.assertEqual(absent_li.weight, 0)
        self.assertEqual(absent_gh.status, SignalStatus.ABSENT_OK)
        self.assertEqual(absent_gh.weight, 0)

    def test_e2e_clean_us_candidate_without_linkedin_or_github_auto_safes(self) -> None:
        app = _make_app(linkedin_url="", github_url="", resume_text="Senior systems engineer")
        disp = score_application(app, run_baseline_checks(app, self.policy), self.policy)
        self.assertEqual(disp.verdict, OperationalVerdict.AUTO_SAFE)
        self.assertEqual(disp.training_eligibility, TrainingEligibility.ELIGIBLE_SAFE)
        self.assertEqual(disp.coverage_gaps, ())

    def test_e2e_stealth_patient_zero_canadian_phone_passes_unverified_and_abstains_ml(self) -> None:
        app = _make_app(phone="+1-416-555-0199")
        disp = score_application(app, run_baseline_checks(app, self.policy), self.policy)
        self.assertEqual(disp.verdict, OperationalVerdict.PASS_UNVERIFIED)
        self.assertEqual(disp.lean, LeanDirection.NONE)
        self.assertEqual(disp.training_eligibility, TrainingEligibility.ABSTAIN_COVERAGE_GAP)
        self.assertEqual(disp.coverage_gaps, ("telecom:phone_coverage",))

    def test_e2e_noisy_legit_vpn_with_resume_linkedin_escalates_lean_safe(self) -> None:
        app = _make_app(
            linkedin_url="",
            resume_text="Profile: linkedin.com/in/jordan-lee",
            upstream_flags={"multi_vpn": True},
        )
        disp = score_application(app, run_baseline_checks(app, self.policy), self.policy)
        self.assertEqual(disp.total_risk_score, 15)
        self.assertEqual(disp.verdict, OperationalVerdict.ESCALATE_HUMAN)
        self.assertEqual(disp.lean, LeanDirection.SAFE)
        self.assertEqual(disp.training_eligibility, TrainingEligibility.ABSTAIN_AMBIGUOUS)

    def test_e2e_disposable_email_plus_upstream_rollup_cannot_double_count(self) -> None:
        app = _make_app(
            email="actor@mailinator.com",
            upstream_flags={"throwaway_domain": True, "multiple_suspicious_signals": True},
        )
        signals = run_baseline_checks(app, self.policy)
        disp = score_application(app, signals, self.policy)
        self.assertEqual(disp.total_risk_score, 35)
        self.assertEqual(disp.distinct_hit_families, (SignalFamily.EMAIL_DOMAIN,))
        self.assertEqual(disp.verdict, OperationalVerdict.ESCALATE_HUMAN)
        self.assertEqual(disp.lean, LeanDirection.CRITICAL)
        self.assertIn(f"EV-{app.app_id}-EMAIL-BASE", disp.evidence_ids)
        self.assertIn(f"EV-{app.app_id}-UP-THROWAWAY_DOMAIN", disp.evidence_ids)
        self.assertIn(f"EV-{app.app_id}-UP-MULTIPLE_SUSPICIOUS_SIGNALS", disp.evidence_ids)

    def test_e2e_coordinated_campaign_hits_auto_critical_and_possible_hire_overrides(self) -> None:
        campaign_app = _make_app(
            upstream_flags={"burner_carrier": True},
            shared_30d_flags={"phone": True},
            possible_hire=False,
        )
        disp = score_application(
            campaign_app, run_baseline_checks(campaign_app, self.policy), self.policy
        )
        self.assertEqual(disp.total_risk_score, 75)
        self.assertEqual(disp.verdict, OperationalVerdict.AUTO_CRITICAL)
        self.assertEqual(disp.training_eligibility, TrainingEligibility.ELIGIBLE_CRITICAL)

        late_stage = _make_app(
            upstream_flags={"burner_carrier": True},
            shared_30d_flags={"phone": True},
            possible_hire=True,
        )
        ph_disp = score_application(
            late_stage, run_baseline_checks(late_stage, self.policy), self.policy
        )
        self.assertEqual(ph_disp.verdict, OperationalVerdict.ESCALATE_HUMAN)
        self.assertEqual(ph_disp.lean, LeanDirection.CRITICAL)
        self.assertTrue(ph_disp.possible_hire_escalated)

    def test_shared_30d_ip_only_stays_low_specificity_lean_safe(self) -> None:
        app = _make_app(shared_30d_flags={"ip": True})
        disp = score_application(app, run_baseline_checks(app, self.policy), self.policy)
        self.assertEqual(disp.total_risk_score, 10)
        self.assertEqual(disp.verdict, OperationalVerdict.ESCALATE_HUMAN)
        self.assertEqual(disp.lean, LeanDirection.SAFE)
        self.assertEqual(disp.training_eligibility, TrainingEligibility.ABSTAIN_AMBIGUOUS)


if __name__ == "__main__":
    unittest.main()
