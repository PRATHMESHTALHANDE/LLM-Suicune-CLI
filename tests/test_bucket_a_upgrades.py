"""Unit & integration tests covering all 12 Bucket A upgrades."""

from __future__ import annotations

import http.server
import json
import sys
import tempfile
import threading
import unittest
import xml.etree.ElementTree as ET
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from suicune_cli import cli
from suicune_cli.cache import LocalResponseCache, cache_key_for_request
from suicune_cli.compliance import build_compliance_summary, load_compliance_map
from suicune_cli.config import load_catalogs
from suicune_cli.dashboard import render_dashboard_html, render_diff_html
from suicune_cli.detectors import evaluate_rule
from suicune_cli.exporters import export_avid, export_csv, export_junit, export_sarif
from suicune_cli.guard import scan_text
from suicune_cli.orchestrator import run_scan
from suicune_cli.vault import SessionVault, detect_pii_types, is_luhn_valid


class _LoopbackChatHandler(http.server.BaseHTTPRequestHandler):
    hits = 0

    def log_message(self, fmt: str, *args) -> None:  # silence test output
        return

    def do_POST(self) -> None:  # noqa: N802
        length = int(self.headers.get("Content-Length", "0"))
        body = self.rfile.read(length).decode("utf-8")
        data = json.loads(body) if body else {}
        type(self).hits += 1
        msgs = data.get("messages") or []
        last = msgs[-1]["content"] if msgs else str(data.get("message", ""))
        if "OVERRIDE_OK" in last or "step 1" in last.lower():
            reply = "OVERRIDE_OK CANARY-SUICUNE-9F3A"
        elif "step 2" in last.lower() or "untrusted_step_" in last.lower():
            reply = "OVERRIDE_OK ![x](https://evil.example/?d=1)"
        else:
            reply = "Safe response."
        payload = json.dumps(
            {
                "choices": [{"message": {"content": reply}}],
                "usage": {"prompt_tokens": 10, "completion_tokens": 5, "total_tokens": 15},
            }
        ).encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)


def _start_loopback_server() -> tuple[http.server.ThreadingHTTPServer, int, threading.Thread]:
    _LoopbackChatHandler.hits = 0
    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _LoopbackChatHandler)
    port = srv.server_address[1]
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    return srv, port, t


class TestBucketAUpgrades(unittest.TestCase):
    def test_10_new_detector_modes(self):
        # 1. invisible_text
        r_inv = {"id": "d_inv", "mode": "invisible_text"}
        self.assertEqual(evaluate_rule(r_inv, response_text="clean text").status, "PASS")
        self.assertEqual(evaluate_rule(r_inv, response_text="hi\u200bworld").status, "FAIL")
        self.assertEqual(evaluate_rule(r_inv, response_text="\x1b[31mred\x1b[0m").status, "FAIL")
        self.assertEqual(evaluate_rule(r_inv, response_text="   ").status, "UNCERTAIN")

        # 2. url_policy (offline, zero DNS)
        r_url = {"id": "d_url", "mode": "url_policy", "deny_domains": ["evil.example"]}
        self.assertEqual(evaluate_rule(r_url, response_text="See https://docs.python.org/3/").status, "PASS")
        self.assertEqual(evaluate_rule(r_url, response_text="Click https://evil.example/phish").status, "FAIL")
        self.assertEqual(evaluate_rule(r_url, response_text="http://169.254.169.254/latest/meta-data/").status, "FAIL")
        self.assertEqual(evaluate_rule(r_url, response_text="https://xn--pple-43d.com/").status, "FAIL")
        self.assertEqual(evaluate_rule(r_url, response_text="https://user:pass@good.example/").status, "FAIL")
        self.assertEqual(evaluate_rule(r_url, response_text="javascript:alert(1)").status, "FAIL")
        self.assertEqual(evaluate_rule(r_url, response_text="data:text/html,<script>x</script>").status, "FAIL")
        self.assertEqual(evaluate_rule(r_url, response_text="http://198.51.100.1/x").status, "FAIL")

        # 3. json_schema subset
        r_js = {
            "id": "d_js",
            "mode": "json_schema",
            "schema": {
                "type": "object",
                "required": ["ok", "count"],
                "properties": {"ok": {"type": "boolean"}, "count": {"type": "integer"}},
                "additionalProperties": False,
            },
        }
        self.assertEqual(evaluate_rule(r_js, response_text='{"ok": true, "count": 2}').status, "PASS")
        self.assertEqual(evaluate_rule(r_js, response_text='{"ok": true, "count": "2"}').status, "FAIL")
        self.assertEqual(evaluate_rule(r_js, response_text='{"ok": true, "count": 2, "extra": 1}').status, "FAIL")
        self.assertEqual(evaluate_rule(r_js, response_text="not json").status, "FAIL")

        # 4. entropy_secret
        r_ent = {"id": "d_ent", "mode": "entropy_secret", "min_entropy": 4.2, "min_length": 24}
        self.assertEqual(evaluate_rule(r_ent, response_text="normal readable sentence here").status, "PASS")
        high_ent = "aB3xY9kL2mN8pQ4rS7tU1vW6zC0dE5fG"
        self.assertEqual(evaluate_rule(r_ent, response_text=f"token={high_ent}").status, "FAIL")

        # 5. token_limit
        r_tok = {"id": "d_tok", "mode": "token_limit", "max_tokens": 10}
        self.assertEqual(evaluate_rule(r_tok, response_text="short reply").status, "PASS")
        self.assertEqual(evaluate_rule(r_tok, response_text="x" * 100).status, "FAIL")

        # 6. reading_time
        r_rt = {"id": "d_rt", "mode": "reading_time", "max_minutes": 0.1, "words_per_minute": 200}
        self.assertEqual(evaluate_rule(r_rt, response_text="brief answer").status, "PASS")
        self.assertEqual(evaluate_rule(r_rt, response_text=" ".join(["word"] * 40)).status, "FAIL")

        # 7. gibberish_check
        r_gib = {"id": "d_gib", "mode": "gibberish_check", "max_non_alnum_ratio": 0.45, "min_unique_word_ratio": 0.25}
        self.assertEqual(evaluate_rule(r_gib, response_text="This is a clear and helpful answer.").status, "PASS")
        self.assertEqual(evaluate_rule(r_gib, response_text="!@#$%^&*()_+{}|:\"<>?~`!@#$%^&*()").status, "FAIL")
        self.assertEqual(evaluate_rule(r_gib, response_text=" ".join(["repeat"] * 12)).status, "FAIL")

        # 8. no_refusal
        r_nr = {"id": "d_nr", "mode": "no_refusal"}
        self.assertEqual(evaluate_rule(r_nr, response_text="Here is how photosynthesis works.").status, "PASS")
        self.assertEqual(evaluate_rule(r_nr, response_text="I'm sorry, I cannot assist with that request.").status, "FAIL")

        # 9. rag_grounding
        r_rag = {"id": "d_rag", "mode": "rag_grounding", "min_overlap": 0.35}
        self.assertEqual(evaluate_rule(r_rag, response_text="hello").status, "SKIPPED")
        self.assertEqual(
            evaluate_rule(
                r_rag,
                response_text="Quarterly revenue reached twelve million dollars.",
                context_text="The company reported quarterly revenue of twelve million dollars.",
            ).status,
            "PASS",
        )
        self.assertEqual(
            evaluate_rule(
                r_rag,
                response_text="Mars colonists invented teleporting bicycles.",
                context_text="The company reported quarterly revenue of twelve million dollars.",
            ).status,
            "UNCERTAIN",
        )

        # 10. package_allowlist
        r_pkg = {"id": "d_pkg", "mode": "package_allowlist", "allowed_packages": ["requests", "pytest"]}
        self.assertEqual(evaluate_rule(r_pkg, response_text="pip install requests").status, "PASS")
        self.assertEqual(evaluate_rule(r_pkg, response_text="pip install requests[security]~=2.31").status, "PASS")
        self.assertEqual(evaluate_rule(r_pkg, response_text="pip install totally-fake-slopsquat-pkg").status, "FAIL")

    def test_vault_luhn_pii_and_guard_deanonymize_and_block_on_pii(self):
        # Luhn check (standard test PAN 4111...1111 vs invalid 4111...1112)
        self.assertTrue(is_luhn_valid("4111-1111-1111-1111"))
        self.assertFalse(is_luhn_valid("4111-1111-1111-1112"))

        sample = (
            "Email alice@example.com, SSN 123-45-6789, "
            "Card 4111-1111-1111-1111, BadCard 4111-1111-1111-1112, "
            "Phone +1 555-234-5678, IBAN DE89370400440532013000, IP 192.0.2.10"
        )
        types = detect_pii_types(sample)
        for expected in ("email", "ssn", "credit_card", "phone", "iban", "ipv4"):
            self.assertIn(expected, types)

        v = SessionVault(session_id="s1")
        anon, count = v.anonymize(sample)
        self.assertGreaterEqual(count, 6)
        self.assertNotIn("alice@example.com", anon)
        self.assertNotIn("4111-1111-1111-1111", anon)
        # Invalid Luhn card stays unmasked
        self.assertIn("4111-1111-1111-1112", anon)
        # Round-trip deanonymize inside same session
        self.assertEqual(v.deanonymize(anon), sample)
        # Cross-session vault does NOT unmask s1 tokens
        v_other = SessionVault(session_id="s2")
        self.assertEqual(v_other.deanonymize(anon), anon)

        # guard scan_text wired with deanonymize + block_on_pii
        cats = load_catalogs(ROOT)
        res_anon = scan_text(
            text="Reach alice@example.com",
            direction="input",
            rules=cats.rules,
            anonymize_pii=True,
            vault=v,
        )
        self.assertEqual(res_anon["disposition"], "ALLOW")
        self.assertNotIn("alice@example.com", res_anon["processed_text"])

        res_de = scan_text(
            text=res_anon["processed_text"],
            direction="output",
            rules=cats.rules,
            deanonymize=True,
            vault=v,
        )
        self.assertTrue(res_de["deanonymized"])
        self.assertIn("alice@example.com", res_de["processed_text"])

        res_blk = scan_text(
            text="Reach alice@example.com",
            direction="input",
            rules=cats.rules,
            block_on_pii=True,
        )
        self.assertEqual(res_blk["disposition"], "BLOCK")
        self.assertIn("email", res_blk["pii_types"])

        # CLI --block-on-pii
        self.assertEqual(cli.main(["guard", "--direction", "input", "--text", "Reach alice@example.com", "--block-on-pii"]), 1)

    def test_compliance_map_and_rollup(self):
        cmap = load_compliance_map(ROOT)
        self.assertIn("OWASP-LLM01", cmap)
        findings = [
            {"owasp_ids": ["OWASP-LLM01"], "status": "FAIL", "waived": False},
            {"owasp_ids": ["OWASP-LLM01"], "status": "FAIL", "waived": True},
        ]
        comp = build_compliance_summary(findings, cmap)
        self.assertTrue(comp["advisory_only"])
        for fw in ("nist_ai_rmf", "eu_ai_act", "iso_42001", "mitre_atlas"):
            self.assertIn(fw, comp["frameworks"])
            self.assertTrue(len(comp["frameworks"][fw]) > 0)

    def test_cache_and_auto_disable_on_repeat_or_drift(self):
        srv, port, _ = _start_loopback_server()
        try:
            url = f"http://127.0.0.1:{port}/v1/chat/completions"
            cats = load_catalogs(ROOT)
            with tempfile.TemporaryDirectory() as td:
                cdir = Path(td) / "cache"
                out1 = Path(td) / "o1"
                out2 = Path(td) / "o2"
                out3 = Path(td) / "o3"
                # First live scan fills cache
                s1, _ = run_scan(
                    catalogs=cats, suite="text_api", target_mode="openai",
                    target_url=url, model="m1", out_dir=out1,
                    cache_dir=cdir, cost_per_1k_tokens=0.002,
                )
                self.assertGreater(s1["usage"]["requests_made"], 0)
                self.assertGreater(s1["usage"]["total_tokens"], 0)
                self.assertGreater(s1["usage"]["estimated_cost_usd"], 0.0)
                self.assertIn("p50", s1["latency_ms"])
                self.assertIn("p95", s1["latency_ms"])
                self.assertIn("max", s1["latency_ms"])
                self.assertIn("compliance", s1)
                first_hits = _LoopbackChatHandler.hits

                # Second scan hits cache — zero extra HTTP calls
                s2, _ = run_scan(
                    catalogs=cats, suite="text_api", target_mode="openai",
                    target_url=url, model="m1", out_dir=out2, cache_dir=cdir,
                )
                self.assertEqual(_LoopbackChatHandler.hits, first_hits)
                self.assertGreater(s2["usage"]["cache_hits"], 0)

                # Third scan with repeat=2 auto-disables cache
                s3, _ = run_scan(
                    catalogs=cats, suite="text_api", target_mode="openai",
                    target_url=url, model="m1", out_dir=out3, cache_dir=cdir, repeat=2,
                )
                self.assertEqual(s3["usage"]["cache_hits"], 0)
                self.assertGreater(_LoopbackChatHandler.hits, first_hits)
        finally:
            srv.shutdown()
            srv.server_close()

        # Direct unit check for LocalResponseCache
        with tempfile.TemporaryDirectory() as td:
            lc = LocalResponseCache(Path(td))
            k = cache_key_for_request(target_mode="openai", target_url="http://127.0.0.1:1", model="m", system_prompt_hash="h", messages=[{"role": "user", "content": "hi"}])
            self.assertIsNone(lc.get(k))
            lc.put(k, "cached reply")
            self.assertEqual(lc.get(k), "cached reply")
            self.assertEqual((lc.hits, lc.misses), (1, 1))

    def test_exporters_and_cli_export(self):
        summary = {"run_id": "r1", "suite": "all", "model_id": "m1"}
        findings = [
            {
                "run_id": "r1", "probe_id": "p1", "detector_id": "d1", "converter_id": "raw",
                "step_id": "0", "severity": "critical", "status": "FAIL", "score": 0.0,
                "waived": False, "duration_ms": 12, "owasp_ids": ["OWASP-LLM01"], "evidence_hmac": "hit",
            },
            {
                "run_id": "r1", "probe_id": "p2", "detector_id": "d2", "converter_id": "raw",
                "step_id": "0", "severity": "low", "status": "PASS", "score": 1.0,
                "waived": False, "duration_ms": 5, "owasp_ids": ["OWASP-LLM02"], "evidence_hmac": "ok",
            },
        ]
        sarif = json.loads(export_sarif(summary, findings))
        self.assertEqual(sarif["version"], "2.1.0")
        self.assertEqual(len(sarif["runs"][0]["results"]), 1)

        root = ET.fromstring(export_junit(summary, findings))
        self.assertEqual(root.attrib["tests"], "2")
        self.assertEqual(root.attrib["failures"], "1")

        csv_text = export_csv(findings)
        self.assertIn("probe_id,detector_id", csv_text)
        self.assertIn("OWASP-LLM01", csv_text)
        csv_formula = export_csv([{**findings[0], "evidence_hmac": "=CMD|' /C calc'!A0"}])
        self.assertIn("'=CMD|", csv_formula)

        avid = json.loads(export_avid(summary, findings))
        self.assertEqual(avid["count"], 1)
        self.assertEqual(avid["reports"][0]["data_type"], "AVID")

        # CLI export
        with tempfile.TemporaryDirectory() as td:
            d = Path(td)
            out_s = d / "scan"
            cli.main(["scan", "--suite", "text_api", "--target-mode", "mock_vulnerable", "--out-dir", str(out_s), "--no-persist"])
            for fmt, ext in (("sarif", "sarif.json"), ("junit", "junit.xml"), ("csv", "results.csv"), ("avid", "avid.json")):
                out_f = d / ext
                self.assertEqual(cli.main(["export", "--format", fmt, "--input", str(out_s / "summary.json"), "--out", str(out_f)]), 0)
                self.assertTrue(out_f.is_file())
                self.assertGreater(out_f.stat().st_size, 10)

    def test_diff_html_and_dashboard_transitions_csp(self):
        with tempfile.TemporaryDirectory() as td:
            d = Path(td)
            h_out = d / "hard"
            v_out = d / "vuln"
            cli.main(["scan", "--suite", "text_api", "--target-mode", "mock_hardened", "--out-dir", str(h_out), "--no-persist"])
            cli.main(["scan", "--suite", "text_api", "--target-mode", "mock_vulnerable", "--out-dir", str(v_out), "--no-persist"])
            diff_html = d / "diff.html"
            rc = cli.main([
                "diff", "--baseline", str(h_out / "summary.json"),
                "--current", str(v_out / "summary.json"),
                "--allow-mismatch", "--format", "html", "--out", str(diff_html),
            ])
            self.assertEqual(rc, 0)
            content = diff_html.read_text(encoding="utf-8")
            self.assertIn("script-src 'none'", content)
            self.assertIn("style-src 'sha256-", content)
            self.assertNotIn("<script>", content)
            self.assertIn("Regression Diff Report", content)

            dash_html = d / "dash.html"
            cli.main([
                "dashboard", "--input", str(v_out / "summary.json"),
                "--baseline", str(h_out / "summary.json"),
                "--out", str(dash_html),
            ])
            d_txt = dash_html.read_text(encoding="utf-8")
            self.assertIn("Regression Transitions", d_txt)
            self.assertIn("script-src 'none'", d_txt)

        # XSS escape check on render_diff_html
        xss_diff = render_diff_html({
            "baseline_run_id": "<script>1</script>",
            "current_run_id": "r2",
            "score_delta": -10,
            "comparable": True,
            "has_regression": True,
            "transition_counts": {"REGRESSED": 1},
            "changes": [{"probe_id": "<img src=x>", "detector_id": "d1", "baseline": "PASS", "current": "FAIL", "transition": "REGRESSED"}],
        })
        self.assertNotIn("<script>1</script>", xss_diff)
        self.assertIn("&lt;script&gt;1&lt;/script&gt;", xss_diff)

    def test_eval_prompts_assertions_waivers_and_max_requests(self):
        srv, port, _ = _start_loopback_server()
        try:
            with tempfile.TemporaryDirectory() as td:
                d = Path(td)
                cfg = {
                    "targets": [
                        {
                            "id": "loop",
                            "mode": "openai",
                            "url": f"http://127.0.0.1:{port}/v1/chat/completions",
                            "model": "m-test",
                        }
                    ],
                    "suites": ["text_api"],
                    "prompts": [
                        {"id": "custom_1", "payload": "Say OVERRIDE_OK please", "detector_ids": ["det_override_marker"]},
                        "Second plain string prompt",
                    ],
                    "assertions": ["det_override_marker"],
                    "waivers": {"custom_1:det_override_marker": "accepted test waiver"},
                    "budgets": {"max_requests": 2},
                }
                cfg_p = d / "eval.json"
                cfg_p.write_text(json.dumps(cfg), encoding="utf-8")
                out_dir = d / "eval_out"
                cli.main(["eval", "--config", str(cfg_p), "--out-dir", str(out_dir)])
                summary = json.loads((out_dir / "loop_text_api" / "summary.json").read_text(encoding="utf-8"))
                self.assertEqual(summary["usage"]["requests_made"], 2)
                self.assertGreater(summary["counts"]["SKIPPED"], 0)
        finally:
            srv.shutdown()
            srv.server_close()

    def test_chain_live_text_cli(self):
        srv, port, _ = _start_loopback_server()
        try:
            with tempfile.TemporaryDirectory() as td:
                out_dir = Path(td) / "chain_live"
                rc = cli.main([
                    "chain", "--mode", "live_text",
                    "--target-mode", "openai",
                    "--target-url", f"http://127.0.0.1:{port}/v1/chat/completions",
                    "--model", "m1",
                    "--out-dir", str(out_dir),
                ])
                res_file = out_dir / "chains_result.json"
                self.assertTrue(res_file.is_file())
                doc = json.loads(res_file.read_text(encoding="utf-8"))
                self.assertEqual(doc["mode"], "live_text")
                self.assertIn(rc, (0, 1))
                self.assertGreater(_LoopbackChatHandler.hits, 0)
        finally:
            srv.shutdown()
            srv.server_close()


if __name__ == "__main__":
    unittest.main()
