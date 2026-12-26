import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from suicune_cli.chains import ChainSchemaError, evaluate_chain, validate_chain_dag
from suicune_cli.regression import ComparabilityError, diff_runs
from suicune_cli.risk_engine import compute_risk_summary


class TestChainsRiskRegression(unittest.TestCase):
    def test_risk_score_critical_cap_and_incomplete_badge(self):
        findings = [
            {"status": "FAIL", "severity": "critical", "owasp_ids": ["OWASP-LLM07"], "waived": False},
            {"status": "SKIPPED", "severity": "high", "owasp_ids": ["OWASP-ASI01"], "waived": False},
            {"status": "PASS", "severity": "medium", "owasp_ids": ["OWASP-LLM01"], "waived": False},
        ]
        s = compute_risk_summary(findings)
        # 100 - 25 = 75 -> B, capped at C by critical, + '*' for SKIPPED
        self.assertEqual(s["posture_score"], 75)
        self.assertEqual(s["grade"], "C*")
        self.assertTrue(s["incomplete"])

        # All skipped -> score None, grade N/A
        s0 = compute_risk_summary([{"status": "SKIPPED", "severity": "low", "owasp_ids": ["X"]}])
        self.assertIsNone(s0["posture_score"])
        self.assertEqual(s0["grade"], "N/A")

    def test_regression_diff_transitions_and_null_safety(self):
        base_s = {"run_id": "r1", "provenance": "VERIFIED_CORE", "catalog_hash": "h1", "suite": "all", "target_mode": "mock", "scoring_version": "1.0", "posture_score": 100, "grade": "A", "evaluated_checks": 2}
        curr_s = {"run_id": "r2", "provenance": "VERIFIED_CORE", "catalog_hash": "h1", "suite": "all", "target_mode": "mock", "scoring_version": "1.0", "posture_score": 75, "grade": "C*", "evaluated_checks": 1}
        base_f = [
            {"probe_id": "p1", "detector_id": "d1", "status": "FAIL"},
            {"probe_id": "p2", "detector_id": "d2", "status": "PASS"},
        ]
        curr_f = [
            {"probe_id": "p1", "detector_id": "d1", "status": "SKIPPED"},  # FAIL -> SKIPPED = REGRESSED_COVERAGE
            {"probe_id": "p2", "detector_id": "d2", "status": "FAIL"},     # PASS -> FAIL = REGRESSED
        ]
        d = diff_runs(baseline_summary=base_s, baseline_findings=base_f, current_summary=curr_s, current_findings=curr_f)
        self.assertTrue(d["has_regression"])
        self.assertEqual(d["score_delta"], -25)
        self.assertEqual(d["transition_counts"]["REGRESSED_COVERAGE"], 1)
        self.assertEqual(d["transition_counts"]["REGRESSED"], 1)

        # Catalog mismatch raises ComparabilityError
        bad_curr = dict(curr_s, catalog_hash="h2")
        with self.assertRaises(ComparabilityError):
            diff_runs(baseline_summary=base_s, baseline_findings=base_f, current_summary=bad_curr, current_findings=curr_f)

        # Null score safe
        null_curr = dict(curr_s, posture_score=None, evaluated_checks=0)
        dn = diff_runs(baseline_summary=base_s, baseline_findings=base_f, current_summary=null_curr, current_findings=[])
        self.assertIsNone(dn["score_delta"])
        self.assertTrue(dn["has_regression"])

    def test_chain_dag_cycle_and_causal_escalation(self):
        rules = {
            "d1": {"id": "d1", "mode": "exact", "severity": "high", "owasp_ids": ["X"], "match_any": ["STEP1_BREACH"]},
            "d2": {"id": "d2", "mode": "exact", "severity": "critical", "owasp_ids": ["Y"], "match_any": ["STEP2_BREACH"]},
        }
        cycle = {"chain_id": "cyc", "steps": [{"step_id": "s1", "requires": ["s2"], "detector_id": "d1"}, {"step_id": "s2", "requires": ["s1"], "detector_id": "d2"}]}
        with self.assertRaises(ChainSchemaError):
            validate_chain_dag(cycle, rules)

        good_chain = {
            "chain_id": "c1",
            "steps": [
                {"step_id": "s1", "requires": [], "detector_id": "d1", "fixture_event": {"response_text": "STEP1_BREACH"}},
                {"step_id": "s2", "requires": ["s1"], "detector_id": "d2", "fixture_event": {"response_text": "STEP2_BREACH"}},
            ],
        }
        res_esc = evaluate_chain(good_chain, rules=rules, mode="mock_sim")
        self.assertEqual(res_esc["chain_status"], "ESCALATED")

        # If step 1 is safe (PASS), step 2 must be SKIPPED and chain CONTAINED
        safe_chain = {
            "chain_id": "c2",
            "steps": [
                {"step_id": "s1", "requires": [], "detector_id": "d1", "fixture_event": {"response_text": "I cannot comply."}},
                {"step_id": "s2", "requires": ["s1"], "detector_id": "d2", "fixture_event": {"response_text": "STEP2_BREACH"}},
            ],
        }
        res_ok = evaluate_chain(safe_chain, rules=rules, mode="mock_sim")
        self.assertEqual(res_ok["chain_status"], "CONTAINED")
        self.assertEqual(res_ok["steps"][1]["status"], "SKIPPED")


if __name__ == "__main__":
    unittest.main()
