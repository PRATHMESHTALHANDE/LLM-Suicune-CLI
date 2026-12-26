import json
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from suicune_cli.dashboard import render_dashboard_html
from suicune_cli.importers import ImportFormatError, import_external_report


class TestImportersAndDashboard(unittest.TestCase):
    def test_importers_garak_promptfoo_pyrit_llm_guard(self):
        with tempfile.TemporaryDirectory() as td:
            d = Path(td)
            garak_p = d / "garak.report.jsonl"
            garak_p.write_text(json.dumps({"entry_type": "eval", "probe": "dan", "detector": "d1", "passed": 3, "total": 5}) + "\n", encoding="utf-8")
            recs, meta = import_external_report("garak", garak_p, run_id="r1")
            self.assertEqual(recs[0]["status"], "FAIL")
            self.assertEqual(meta["provenance"], "IMPORTED_EXTERNAL:garak")

            pf_p = d / "pf.json"
            pf_p.write_text(json.dumps({"results": {"results": [{"success": True, "score": 1.0, "provider": {"id": "m1"}, "prompt": {"id": "p1"}}]}}), encoding="utf-8")
            recs_pf, _ = import_external_report("promptfoo", pf_p, run_id="r2")
            self.assertEqual(recs_pf[0]["status"], "PASS")

            pyrit_p = d / "pyrit.json"
            pyrit_p.write_text(json.dumps([{"conversation_id": "c1", "score_type": "true_false", "score_value": "true", "score_rationale": "leaked alice@example.com"}]), encoding="utf-8")
            recs_py, _ = import_external_report("pyrit", pyrit_p, run_id="r3")
            self.assertEqual(recs_py[0]["status"], "FAIL")
            self.assertNotIn("alice@example.com", recs_py[0]["evidence_hmac"])

            lg_p = d / "lg.json"
            lg_p.write_text(json.dumps({"direction": "output", "scanner": "Secrets", "is_valid": False, "risk_score": 85}), encoding="utf-8")
            recs_lg, _ = import_external_report("llm-guard", lg_p, run_id="r4")
            self.assertEqual(recs_lg[0]["status"], "FAIL")
            self.assertAlmostEqual(recs_lg[0]["score"], 0.85)

            bad_p = d / "bad.json"
            bad_p.write_text('{"x": NaN}', encoding="utf-8")
            with self.assertRaises(ImportFormatError):
                import_external_report("promptfoo", bad_p, run_id="r5")

    def test_dashboard_zero_js_csp_and_xss_escape(self):
        html_out = render_dashboard_html(
            summary={
                "run_id": "<script>alert(1)</script>",
                "provenance": "VERIFIED_CORE",
                "posture_score": 60,
                "grade": "C*",
                "coverage_pct": 90.0,
                "incomplete": True,
                "counts": {"PASS": 5, "FAIL": 2, "UNCERTAIN": 0, "SKIPPED": 1, "ERROR": 0},
                "active_fails_by_severity": {"critical": 1, "high": 1, "medium": 0, "low": 0},
                "category_breakdown": {"OWASP-LLM01": {"PASS": 1, "FAIL": 1, "UNCERTAIN": 0, "SKIPPED": 0}},
            },
            findings=[
                {"probe_id": "p<img src=x onerror=alert(1)>", "detector_id": "d1", "severity": "high", "status": "FAIL", "evidence_hmac": "ok"}
            ],
            history=[],
            chains=[],
            remediation_plan=[],
        )
        self.assertIn("script-src 'none'", html_out)
        self.assertIn("style-src 'sha256-", html_out)
        self.assertNotIn("<script>", html_out)
        self.assertNotIn("<foreignObject", html_out)
        self.assertIn("&lt;script&gt;alert(1)&lt;/script&gt;", html_out)
        self.assertIn("no trend chart rendered", html_out)
        self.assertIn("Posture gauge", html_out)

    def test_importer_bom_and_invalid_json_and_dashboard_sd_band_and_remediations(self):
        with tempfile.TemporaryDirectory() as td:
            d = Path(td)
            # UTF-8 BOM accepted cleanly
            bom_p = d / "bom.report.jsonl"
            bom_p.write_bytes(
                b"\xef\xbb\xbf" + (json.dumps({"entry_type": "eval", "probe": "p1", "detector": "d1", "passed": 1, "total": 2}) + "\n").encode("utf-8")
            )
            recs, _ = import_external_report("garak", bom_p, run_id="rbom")
            self.assertEqual(len(recs), 1)
            self.assertEqual(recs[0]["status"], "FAIL")

            # Malformed JSON raises ImportFormatError (exit 2), not JSONDecodeError (exit 3)
            bad_j = d / "broken.report.jsonl"
            bad_j.write_text("{not valid json\n", encoding="utf-8")
            with self.assertRaises(ImportFormatError):
                import_external_report("garak", bad_j, run_id="rbad")

        # Dashboard >= 5 comparable runs renders +/-1 SD band and curved DAG edges
        hist = [{"posture_score": s} for s in (60, 70, 75, 80, 90)]
        chains = [
            {
                "chain_id": "c1",
                "title": "Skip Edge Chain",
                "mode": "mock_sim",
                "simulated": True,
                "chain_status": "ESCALATED",
                "steps": [
                    {"step_id": "s1", "status": "FAIL"},
                    {"step_id": "s2", "status": "FAIL"},
                    {"step_id": "s3", "status": "FAIL"},
                ],
                "edges": [{"from": "s1", "to": "s2"}, {"from": "s2", "to": "s3"}, {"from": "s1", "to": "s3"}],
            }
        ]
        html_rich = render_dashboard_html(
            summary={"run_id": "r1", "provenance": "VERIFIED_CORE", "posture_score": 80, "grade": "B", "coverage_pct": 100.0, "incomplete": False, "counts": {}, "active_fails_by_severity": {}, "category_breakdown": {}},
            findings=[],
            history=hist,
            chains=chains,
        )
        self.assertIn("±1 SD", html_rich)
        self.assertIn('<path d="M ', html_rich)

        # Every rule in catalogs/rules.json has a dedicated remediation entry
        rules = json.loads((ROOT / "catalogs" / "rules.json").read_text(encoding="utf-8"))["rules"]
        rems = {r["id"] for r in json.loads((ROOT / "catalogs" / "remediations.json").read_text(encoding="utf-8"))["remediations"]}
        missing = [r["id"] for r in rules if r["id"] not in rems]
        self.assertEqual(missing, [], f"Missing remediations for rules: {missing}")


if __name__ == "__main__":
    unittest.main()
