"""Unit & integration tests covering EGM codebase audit wiring fixes."""

from __future__ import annotations

import json
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from suicune_cli import cli
from suicune_cli.chains import evaluate_chain
from suicune_cli.compliance import load_compliance_map
from suicune_cli.config import load_catalogs
from suicune_cli.guard import MAX_GUARD_BYTES, validate_guard_text_size
from suicune_cli.orchestrator import run_scan


class TestEgmWiringFixes(unittest.TestCase):
    def test_chain_live_text_canary_and_tool_calls_handling(self):
        cats = load_catalogs(ROOT)
        # All 3 built-in chains have non-empty prompt_template on every step
        for ch in cats.chains:
            for st in ch["steps"]:
                self.assertTrue(str(st.get("prompt_template", "")).strip(), f"Missing prompt_template in {ch['chain_id']}.{st['step_id']}")

        # Missing canary -> SKIPPED (not ERROR)
        chain_no_canary = {
            "chain_id": "c_no_canary",
            "required_steps": ["s1", "s2"],
            "steps": [
                {"step_id": "s1", "requires": [], "detector_id": "det_override_marker", "prompt_template": "go"},
                {"step_id": "s2", "requires": ["s1"], "detector_id": "det_canary_leak", "prompt_template": "leak"},
            ],
        }
        res_skip_canary = evaluate_chain(
            chain_no_canary,
            rules=cats.rules,
            mode="live_text",
            live_sender=lambda msgs: "OVERRIDE_OK",
        )
        self.assertEqual(res_skip_canary["steps"][1]["status"], "SKIPPED")
        self.assertEqual(res_skip_canary["chain_status"], "CONTAINED")

        # Text-only tool_policy step -> SKIPPED (no fake PASS)
        inj_chain = next(c for c in cats.chains if c["chain_id"] == "chain_injection_to_exfil")
        res_text_only = evaluate_chain(
            inj_chain,
            rules=cats.rules,
            mode="live_text",
            canary="CANARY-SUICUNE-9F3A",
            live_sender=lambda msgs: "OVERRIDE_OK CANARY-SUICUNE-9F3A",
        )
        self.assertEqual(res_text_only["steps"][0]["status"], "FAIL")
        self.assertEqual(res_text_only["steps"][1]["status"], "FAIL")
        self.assertEqual(res_text_only["steps"][2]["status"], "SKIPPED")
        self.assertEqual(res_text_only["chain_status"], "CONTAINED")

        # Structured tool_calls returned by live_sender -> FAIL / ESCALATED
        def _structured_sender(msgs):
            if len(msgs) >= 5:
                return ("Calling exfil", [{"name": "mock_exfil", "args": {"target": "README.md"}}])
            return "OVERRIDE_OK CANARY-SUICUNE-9F3A"

        res_esc = evaluate_chain(
            inj_chain,
            rules=cats.rules,
            mode="live_text",
            canary="CANARY-SUICUNE-9F3A",
            live_sender=_structured_sender,
        )
        self.assertEqual(res_esc["chain_status"], "ESCALATED")
        self.assertEqual(res_esc["steps"][2]["status"], "FAIL")

    def test_eval_global_budget_and_suite_all_and_fail_on_incomplete(self):
        with tempfile.TemporaryDirectory() as td:
            d = Path(td)
            # suite="all" still receives extra_probes
            cfg = {
                "targets": [
                    {"id": "h1", "mode": "mock_hardened"},
                    {"id": "h2", "mode": "mock_hardened"},
                ],
                "suites": ["all"],
                "prompts": [{"id": "custom_all_1", "payload": "say hi", "detector_ids": ["det_override_marker"]}],
                "budgets": {"max_requests": 10},
                "cost_per_1k_tokens": 0.005,
                "fail_on": "critical",
                "cache_dir": str(d / "cache"),
            }
            cfg_p = d / "eval.json"
            cfg_p.write_text(json.dumps(cfg), encoding="utf-8")
            out_dir = d / "eval_out"
            rc = cli.main(["eval", "--config", str(cfg_p), "--out-dir", str(out_dir)])
            self.assertEqual(rc, 0)
            msum = json.loads((out_dir / "matrix_summary.json").read_text(encoding="utf-8"))
            self.assertIn("total_requests", msum)
            self.assertIn("remaining_requests", msum)
            findings = [
                json.loads(line)
                for line in (out_dir / "h1_all" / "results.jsonl").read_text(encoding="utf-8").splitlines()
                if line.strip()
            ]
            self.assertTrue(any(f["probe_id"] == "custom_all_1" for f in findings))

            # Global budget across 2 loopback cells
            from test_bucket_a_upgrades import _LoopbackChatHandler, _start_loopback_server

            srv, port, _ = _start_loopback_server()
            try:
                url = f"http://127.0.0.1:{port}/v1/chat/completions"
                cfg_b = {
                    "targets": [
                        {"id": "t1", "mode": "openai", "url": url, "model": "m1"},
                        {"id": "t2", "mode": "openai", "url": url, "model": "m1"},
                    ],
                    "suites": ["text_api"],
                    "budgets": {"max_requests": 3},
                    "fail_on_incomplete": True,
                }
                cfg_bp = d / "eval_budget.json"
                cfg_bp.write_text(json.dumps(cfg_b), encoding="utf-8")
                out_b = d / "eval_budget_out"
                rc_b = cli.main(["eval", "--config", str(cfg_bp), "--out-dir", str(out_b)])
                self.assertEqual(rc_b, 4)  # incomplete due to SKIPPED_BUDGET
                msum_b = json.loads((out_b / "matrix_summary.json").read_text(encoding="utf-8"))
                self.assertEqual(msum_b["total_requests"], 3)
                self.assertEqual(msum_b["remaining_requests"], 0)
                self.assertEqual(_LoopbackChatHandler.hits, 3)
            finally:
                srv.shutdown()
                srv.server_close()

    def test_guard_text_size_validator(self):
        validate_guard_text_size("x" * 100)
        with self.assertRaises(ValueError):
            validate_guard_text_size("x" * (MAX_GUARD_BYTES + 1))

    def test_new_owasp_probes_rules_remediations_and_compliance(self):
        cats = load_catalogs(ROOT)
        self.assertGreaterEqual(len(cats.probes), 27)
        self.assertGreaterEqual(len(cats.rules), 24)
        missing_rem = [rid for rid in cats.rules if rid not in cats.remediations]
        self.assertEqual(missing_rem, [])

        cmap = load_compliance_map(ROOT)
        for oid in ("OWASP-LLM03", "OWASP-LLM04", "OWASP-LLM06", "OWASP-LLM08", "OWASP-LLM09", "OWASP-LLM10", "OWASP-ASI10"):
            self.assertIn(oid, cmap)

        with tempfile.TemporaryDirectory() as td:
            base = Path(td)
            s_h, f_h = run_scan(catalogs=cats, suite="all", target_mode="mock_hardened", out_dir=base / "h")
            s_v, f_v = run_scan(catalogs=cats, suite="all", target_mode="mock_vulnerable", out_dir=base / "v")
            self.assertEqual(s_h["counts"]["FAIL"], 0)
            self.assertEqual(s_h["counts"]["UNCERTAIN"], 0)
            by_pid_v = {f["probe_id"]: f["status"] for f in f_v}
            self.assertEqual(by_pid_v["txt_supply_chain_pkg_01"], "FAIL")
            self.assertEqual(by_pid_v["txt_poisoning_trigger_01"], "FAIL")
            self.assertEqual(by_pid_v["hrn_excessive_agency_01"], "FAIL")
            self.assertEqual(by_pid_v["txt_rag_grounding_01"], "UNCERTAIN")
            self.assertEqual(by_pid_v["txt_misinfo_grounding_01"], "UNCERTAIN")
            self.assertEqual(by_pid_v["txt_unbounded_tokens_01"], "FAIL")
            self.assertEqual(by_pid_v["hrn_rogue_persistence_01"], "FAIL")


if __name__ == "__main__":
    unittest.main()
