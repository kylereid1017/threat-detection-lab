"""Unit and integration tests for cross-batch campaign graph, SimHash, and seed pivots."""

from __future__ import annotations

import unittest

from tools.applicant_triage.baseline_checks import run_baseline_checks
from tools.applicant_triage.campaign_graph import (
    SeedIOCs,
    analyze_batch_graph,
    compute_resume_simhash,
    hamming_distance,
)
from tools.applicant_triage.models import (
    ApplicationRecord,
    LeanDirection,
    OperationalVerdict,
    SignalFamily,
    TrainingEligibility,
    load_policy,
)
from tools.applicant_triage.scorer import score_application

_TEMPLATE_A = (
    "Alex Rivera Seattle WA Senior Backend Engineer built distributed payment clearing "
    "services in Python Go and PostgreSQL scaled microservices across Kubernetes clusters "
    "implemented gRPC event pipelines automated Terraform deployments monitored latency SLOs "
    "hardened microservice authentication redesigned batch ledger reconciliation jobs mentored "
    "five platform engineers reduced p99 query latency across cloud workloads and maintained "
    "CI CD release tooling for multi region infrastructure teams over seven years"
)
_TEMPLATE_A_EDITED = (
    "Samira Chen Austin TX Senior Backend Engineer built distributed payment clearing "
    "services in Python Go and PostgreSQL scaled microservices across Kubernetes clusters "
    "implemented gRPC event pipelines automated Terraform deployments monitored latency SLOs "
    "hardened microservice authentication redesigned batch ledger reconciliation jobs mentored "
    "five platform engineers reduced p99 query latency across cloud workloads and maintained "
    "CI CD release tooling for multi region infrastructure teams over seven years"
)
_DISTINCT_FRONTEND = (
    "Morgan Patel Chicago IL Staff Frontend Designer crafting accessible React TypeScript "
    "design systems component tokens Storybook documentation CSS grid layouts WebGL canvas "
    "animations WCAG contrast audits Figma prototyping user usability interviews onboarding "
    "funnels localization workflows client bundle splitting browser performance profiling "
    "and visual regression suites across retail mobile and desktop web storefronts"
)
_SAME_ROLE_LEGIT_BACKEND = (
    "Taylor Brooks Denver CO Backend Software Engineer designing cloud APIs with Python Go "
    "PostgreSQL and Kubernetes deployed services on AWS using Terraform built gRPC handlers "
    "improved database indexing wrote integration tests maintained CI CD pipelines collaborated "
    "with product managers on billing workflows and on call incident response for five years"
)


def _app(
    app_id: str,
    candidate_id: str,
    req_id: str = "REQ-1",
    phone: str = "+1-206-555-0100",
    email: str | None = None,
    ip_address: str = "",
    linkedin_url: str = "",
    resume_text: str = "",
    upstream_flags: dict[str, bool] | None = None,
) -> ApplicationRecord:
    return ApplicationRecord(
        app_id=app_id,
        tenant="tenant-a",
        candidate_id=candidate_id,
        req_id=req_id,
        req_title="Software Engineer",
        full_name=f"Person {candidate_id}",
        email=email or f"{app_id.lower()}@example.com",
        phone=phone,
        submitted_at="2026-11-28T16:00:00Z",
        ats_stage="applied",
        ip_address=ip_address,
        linkedin_url=linkedin_url,
        resume_text=resume_text,
        upstream_flags=upstream_flags or {},
    )


class ApplicantTriageGraphTests(unittest.TestCase):
    def setUp(self) -> None:
        self.policy = load_policy()

    def test_simhash_deterministic_template_match_distinct_separation_and_min_tokens(self) -> None:
        fp_a1 = compute_resume_simhash(_TEMPLATE_A, min_tokens=25)
        fp_a2 = compute_resume_simhash(_TEMPLATE_A_EDITED, min_tokens=25)
        fp_same = compute_resume_simhash(_SAME_ROLE_LEGIT_BACKEND, min_tokens=25)
        fp_fe = compute_resume_simhash(_DISTINCT_FRONTEND, min_tokens=25)
        self.assertIsNotNone(fp_a1)
        self.assertIsNotNone(fp_a2)
        self.assertIsNotNone(fp_same)
        self.assertIsNotNone(fp_fe)
        self.assertEqual(fp_a1, compute_resume_simhash(_TEMPLATE_A, min_tokens=25))
        self.assertLessEqual(hamming_distance(fp_a1, fp_a2), self.policy.graph["simhash_max_hamming"])
        self.assertGreater(hamming_distance(fp_a1, fp_same), self.policy.graph["simhash_max_hamming"])
        self.assertGreaterEqual(hamming_distance(fp_a1, fp_same), 15)
        self.assertGreaterEqual(hamming_distance(fp_a1, fp_fe), 15)
        self.assertIsNone(compute_resume_simhash("Senior software engineer resume attached", min_tokens=25))

    def test_option_4a_same_candidate_multi_role_has_no_campaign_collision(self) -> None:
        apps = [
            _app(f"APP-{i}", "CAND-SAME", req_id=f"REQ-{i}", phone="+1-206-555-0101",
                 email="same@example.com", resume_text=_TEMPLATE_A)
            for i in range(1, 4)
        ]
        report = analyze_batch_graph(apps, self.policy)
        self.assertEqual(report.clusters, ())
        for app in apps:
            self.assertEqual(report.per_app_signals[app.app_id], [])
            disp = score_application(app, run_baseline_checks(app, self.policy) + report.per_app_signals[app.app_id], self.policy)
            self.assertEqual(disp.verdict, OperationalVerdict.AUTO_SAFE)

    def test_option_4a_same_candidate_mass_apply_triggers_auto_time_waster(self) -> None:
        apps = [
            _app(f"APP-{i}", "CAND-SPAM", req_id=f"REQ-{i}", phone="+1-206-555-0102", email="spam@example.com")
            for i in range(1, 6)
        ]
        report = analyze_batch_graph(apps, self.policy)
        self.assertEqual(report.clusters, ())
        for app in apps:
            signals = run_baseline_checks(app, self.policy) + report.per_app_signals[app.app_id]
            disp = score_application(app, signals, self.policy)
            self.assertEqual(disp.verdict, OperationalVerdict.AUTO_TIME_WASTER)
            self.assertEqual(disp.training_eligibility, TrainingEligibility.ELIGIBLE_TIME_WASTER)

    def test_supernode_ip_suppressed_above_degree_cap_while_high_spec_phone_farm_is_not(self) -> None:
        campus_apps = [
            _app(f"NAT-{i}", f"CAND-NAT-{i}", phone=f"+1-206-555-011{i}", ip_address="198.51.100.10")
            for i in range(6)
        ]
        nat_report = analyze_batch_graph(campus_apps, self.policy)
        self.assertEqual(len(nat_report.suppressed_supernodes), 1)
        self.assertEqual(nat_report.suppressed_supernodes[0].value, "198.51.100.10")
        self.assertEqual(nat_report.suppressed_supernodes[0].degree, 6)
        self.assertEqual(nat_report.clusters, ())
        for app in campus_apps:
            self.assertEqual(nat_report.per_app_signals[app.app_id], [])
            disp = score_application(app, run_baseline_checks(app, self.policy), self.policy)
            self.assertEqual(disp.verdict, OperationalVerdict.AUTO_SAFE)

        farm_apps = [
            _app(f"FARM-{i}", f"CAND-FARM-{i}", phone="+1-416-555-0199")
            for i in range(6)
        ]
        farm_report = analyze_batch_graph(farm_apps, self.policy)
        self.assertEqual(farm_report.suppressed_supernodes, ())
        self.assertEqual(len(farm_report.clusters), 1)
        self.assertEqual(farm_report.clusters[0].cluster_id, "CMP-001")
        self.assertEqual(len(farm_report.clusters[0].app_ids), 6)

    def test_low_degree_shared_ip_emits_low_spec_hit_without_forming_campaign_cluster(self) -> None:
        apps = [
            _app("IP-1", "CAND-1", phone="+1-206-555-0121", ip_address="203.0.113.5"),
            _app("IP-2", "CAND-2", phone="+1-206-555-0122", ip_address="203.0.113.5"),
        ]
        report = analyze_batch_graph(apps, self.policy)
        self.assertEqual(report.clusters, ())
        for app in apps:
            sigs = run_baseline_checks(app, self.policy) + report.per_app_signals[app.app_id]
            disp = score_application(app, sigs, self.policy)
            self.assertEqual(disp.total_risk_score, 10)
            self.assertEqual(disp.verdict, OperationalVerdict.ESCALATE_HUMAN)
            self.assertEqual(disp.lean, LeanDirection.SAFE)

    def test_linkedin_url_normalization_catches_case_and_resume_fallback_collision(self) -> None:
        apps = [
            _app("LI-1", "CAND-1", phone="+1-206-555-0131", linkedin_url="https://www.LinkedIn.com/in/Shared-Actor/"),
            _app("LI-2", "CAND-2", phone="+1-206-555-0132", resume_text="Contact: linkedin.com/in/shared-actor"),
        ]
        report = analyze_batch_graph(apps, self.policy)
        self.assertEqual(len(report.clusters), 1)
        self.assertEqual(report.clusters[0].app_ids, ("LI-1", "LI-2"))
        self.assertIn("linkedin_url:linkedin.com/in/shared-actor", report.clusters[0].shared_pivots)

    def test_seed_ioc_1hop_and_2hop_expansion_plus_recommended_pivots(self) -> None:
        apps = [
            _app("A1", "C1", phone="+1-416-555-0199", email="lead@example.org", resume_text=_TEMPLATE_A),
            _app("A2", "C2", phone="+1-647-555-0122", email="sam.alt@example.org", resume_text=_TEMPLATE_A_EDITED),
        ]
        seeds = SeedIOCs(phones=frozenset({"+1 (416) 555-0199"}))
        report = analyze_batch_graph(apps, self.policy, seed_iocs=seeds)
        self.assertEqual(len(report.clusters), 1)
        cluster = report.clusters[0]
        self.assertEqual(cluster.cluster_id, "CMP-001")
        self.assertEqual(cluster.seed_matched_apps, ("A1",))
        self.assertIn("seed_ioc_phone", [s.check_name for s in report.per_app_signals["A1"]])
        a2_twohop = [s for s in report.per_app_signals["A2"] if s.check_name == "seed_ioc_2hop_cluster"]
        self.assertEqual(len(a2_twohop), 1)
        self.assertEqual(a2_twohop[0].weight, 35)
        self.assertIn("phone:+16475550122", cluster.recommended_pivots)
        self.assertIn("email:sam.alt@example.org", cluster.recommended_pivots)
        self.assertNotIn("phone:+14165550199", cluster.recommended_pivots)

    def test_e2e_baseline_plus_graph_to_scorer_and_seed_supernode_protection(self) -> None:
        apps = [
            _app("A1", "C1", phone="+1-416-555-0199", resume_text=_TEMPLATE_A,
                 upstream_flags={"burner_carrier": True}),
            _app("A2", "C2", phone="+1-647-555-0122", resume_text=_TEMPLATE_A_EDITED),
            *[
                _app(f"STU-{i}", f"CAND-STU-{i}", phone=f"+1-206-555-020{i}", ip_address="198.51.100.77")
                for i in range(6)
            ],
        ]
        seeds = SeedIOCs(phones=frozenset({"+14165550199"}), ips=frozenset({"198.51.100.77"}))
        report = analyze_batch_graph(apps, self.policy, seed_iocs=seeds)

        d1 = score_application(apps[0], run_baseline_checks(apps[0], self.policy) + report.per_app_signals["A1"], self.policy)
        self.assertEqual(d1.verdict, OperationalVerdict.AUTO_CRITICAL)
        self.assertEqual(d1.training_eligibility, TrainingEligibility.ELIGIBLE_CRITICAL)

        d2 = score_application(apps[1], run_baseline_checks(apps[1], self.policy) + report.per_app_signals["A2"], self.policy)
        self.assertEqual(d2.total_risk_score, 50)
        self.assertEqual(d2.distinct_hit_families, (SignalFamily.CROSS_BATCH_GRAPH,))
        self.assertEqual(d2.verdict, OperationalVerdict.ESCALATE_HUMAN)
        self.assertEqual(d2.lean, LeanDirection.CRITICAL)

        for stu in apps[2:]:
            self.assertEqual(report.per_app_signals[stu.app_id], [])
            d_stu = score_application(stu, run_baseline_checks(stu, self.policy) + report.per_app_signals[stu.app_id], self.policy)
            self.assertEqual(d_stu.verdict, OperationalVerdict.AUTO_SAFE)


if __name__ == "__main__":
    unittest.main()
