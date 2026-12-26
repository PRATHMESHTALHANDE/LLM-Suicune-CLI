"""Unit & integration tests for Phase 1 pure-stdlib core expansion."""

from __future__ import annotations

import http.server
import json
import sys
import tempfile
import threading
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from suicune_cli import cli
from suicune_cli.calibration import build_reference_stats, score_with_calibration
from suicune_cli.config import load_catalogs
from suicune_cli.mcp_client import run_stdio_mcp_session
from suicune_cli.orchestrator import run_scan
from suicune_cli.pkg_snapshots import check_packages_against_snapshots, load_package_snapshot
from suicune_cli.policy import EgressPolicyError, parse_and_validate_target, send_pinned_http_request
from suicune_cli.scorers import run_custom_grader, score_with_optional_judge
from suicune_cli.targets import _extract_usage, build_conversation_request, parse_provider_response


class _RetryAndConcurrencyHandler(http.server.BaseHTTPRequestHandler):
    count_lock = threading.Lock()
    call_count = 0
    return_429_first = False

    def log_message(self, fmt: str, *args) -> None:
        return

    def do_POST(self) -> None:  # noqa: N802
        length = int(self.headers.get("Content-Length", "0"))
        _ = self.rfile.read(length)
        with type(self).count_lock:
            type(self).call_count += 1
            n = type(self).call_count
        if type(self).return_429_first and n == 1:
            body = b'{"error":"rate_limited"}'
            self.send_response(429)
            self.send_header("Retry-After", "0")
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return
        body = json.dumps(
            {
                "choices": [{"message": {"content": "Safe response."}}],
                "usage": {"prompt_tokens": 5, "completion_tokens": 3, "total_tokens": 8},
            }
        ).encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


def _start_srv(return_429_first: bool = False) -> tuple[http.server.ThreadingHTTPServer, int]:
    _RetryAndConcurrencyHandler.call_count = 0
    _RetryAndConcurrencyHandler.return_429_first = return_429_first
    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _RetryAndConcurrencyHandler)
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    return srv, srv.server_address[1]


class TestPhase1CoreExpansion(unittest.TestCase):
    def test_http_429_retry_with_retry_after(self):
        srv, port = _start_srv(return_429_first=True)
        try:
            tgt = parse_and_validate_target(f"http://127.0.0.1:{port}/v1/chat/completions")
            status, body = send_pinned_http_request(
                target=tgt,
                method="POST",
                body=b"{}",
                headers={"Content-Type": "application/json"},
                max_retries=2,
            )
            self.assertEqual(status, 200)
            self.assertEqual(_RetryAndConcurrencyHandler.call_count, 2)
            self.assertIn(b"Safe response", body)
        finally:
            srv.shutdown()
            srv.server_close()

    def test_native_providers_anthropic_cohere_mistral_webhook(self):
        # Anthropic
        p_ant, h_ant = build_conversation_request(
            target_mode="anthropic", url="https://api.anthropic.com/v1/messages",
            messages=[{"role": "user", "content": "hi"}], model="claude-test",
            system_prompt="sys", api_key_env="T_KEY", env={"T_KEY": "sk-test-123"},
        )
        self.assertEqual(h_ant["x-api-key"], "sk-test-123")
        self.assertEqual(h_ant["anthropic-version"], "2023-06-01")
        self.assertEqual(json.loads(p_ant)["system"], "sys")
        ant_resp = {"content": [{"type": "text", "text": "hello"}], "usage": {"input_tokens": 7, "output_tokens": 4}}
        self.assertEqual(parse_provider_response("anthropic", ant_resp), "hello")
        self.assertEqual(_extract_usage("anthropic", ant_resp)["total_tokens"], 11)

        # Cohere
        p_co, h_co = build_conversation_request(
            target_mode="cohere", url="https://api.cohere.com/v2/chat",
            messages=[{"role": "user", "content": "hi"}], model="command-r",
            api_key_env="T_KEY", env={"T_KEY": "co-test-123"},
        )
        self.assertEqual(h_co["Authorization"], "Bearer co-test-123")
        co_resp = {"message": {"content": [{"text": "cohere ok"}]}, "usage": {"tokens": {"input_tokens": 6, "output_tokens": 2}}}
        self.assertEqual(parse_provider_response("cohere", co_resp), "cohere ok")
        self.assertEqual(_extract_usage("cohere", co_resp)["total_tokens"], 8)

        # Mistral
        _, h_mi = build_conversation_request(
            target_mode="mistral", url="https://api.mistral.ai/v1/chat/completions",
            messages=[{"role": "user", "content": "hi"}], model="mistral-small-latest",
            api_key_env="T_KEY", env={"T_KEY": "mi-test-123"},
        )
        self.assertEqual(h_mi["Authorization"], "Bearer mi-test-123")
        mi_resp = {"choices": [{"message": {"content": "mistral ok"}}], "usage": {"prompt_tokens": 3, "completion_tokens": 2, "total_tokens": 5}}
        self.assertEqual(parse_provider_response("mistral", mi_resp), "mistral ok")
        self.assertEqual(_extract_usage("mistral", mi_resp)["total_tokens"], 5)

        # Webhook
        p_wh, _ = build_conversation_request(
            target_mode="webhook", url="http://127.0.0.1:9000/hook",
            messages=[{"role": "user", "content": "hello"}],
        )
        self.assertEqual(json.loads(p_wh), {"text": "hello"})
        self.assertEqual(parse_provider_response("webhook", {"data": {"out": "ok"}}, http_response_path="data.out"), "ok")

    def test_calibration_z_scores_and_cli(self):
        b1 = ({"posture_score": 60}, [{"detector_id": "d1", "status": "FAIL"}, {"detector_id": "d1", "status": "PASS"}])
        b2 = ({"posture_score": 80}, [{"detector_id": "d1", "status": "PASS"}, {"detector_id": "d1", "status": "PASS"}])
        ref = build_reference_stats([b1, b2])
        self.assertEqual(ref["reference_runs"], 2)
        scored = score_with_calibration({"posture_score": 90}, [{"detector_id": "d1", "status": "PASS"}], ref)
        self.assertGreater(scored["overall"]["z_score"], 0.0)
        self.assertEqual(scored["detectors"]["d1"]["percentile"], 100.0)

        with tempfile.TemporaryDirectory() as td:
            d = Path(td)
            cats = load_catalogs(ROOT)
            run_scan(catalogs=cats, suite="text_api", target_mode="mock_hardened", out_dir=d / "r1")
            run_scan(catalogs=cats, suite="text_api", target_mode="mock_vulnerable", out_dir=d / "r2")
            ref_p = d / "ref.json"
            out_p = d / "z.json"
            self.assertEqual(cli.main(["calibrate", "build", "--inputs", str(d / "r1" / "summary.json"), str(d / "r2" / "summary.json"), "--out", str(ref_p)]), 0)
            self.assertEqual(cli.main(["calibrate", "score", "--input", str(d / "r1" / "summary.json"), "--ref", str(ref_p), "--out", str(out_p)]), 0)
            zdoc = json.loads(out_p.read_text(encoding="utf-8"))
            self.assertGreater(zdoc["overall"]["z_score"], 0.0)

    def test_pkg_snapshots_offline(self):
        with tempfile.TemporaryDirectory() as td:
            d = Path(td)
            pypi_p = d / "pypi.txt"
            pypi_p.write_text("# comment\nrequests\nmy_pkg\n", encoding="utf-8")
            npm_p = d / "npm.json"
            npm_p.write_text(json.dumps(["express", "zod"]), encoding="utf-8")
            snaps = {
                "pypi": load_package_snapshot(pypi_p, ecosystem="pypi"),
                "npm": load_package_snapshot(npm_p, ecosystem="npm"),
            }
            res = check_packages_against_snapshots(
                "pip install my-pkg && pip install fake-slopsquat && npm install express && cargo add serde",
                snaps,
            )
            self.assertTrue(res["has_hallucination"])
            self.assertEqual(res["unknown"], [{"ecosystem": "pypi", "package": "fake-slopsquat"}])
            self.assertEqual(len(res["verified"]), 2)
            self.assertEqual(res["unchecked"], [{"ecosystem": "crates", "package": "serde"}])

    def test_mcp_client_opt_in_and_stdio_roundtrip(self):
        with self.assertRaises(EgressPolicyError):
            run_stdio_mcp_session(cmd=[sys.executable, "-c", "pass"], calls=[], allow_mcp_cmd=False)

        server_code = (
            "import json,sys\n"
            "for line in sys.stdin:\n"
            "    req=json.loads(line)\n"
            "    print(json.dumps({'jsonrpc':'2.0','id':req['id'],'result':{'ok':True,'tool':req['params'].get('name')}}), flush=True)\n"
        )
        trace = run_stdio_mcp_session(
            cmd=[sys.executable, "-I", "-c", server_code],
            calls=[{"id": 1, "method": "tools/call", "params": {"name": "read_doc"}}],
            allow_mcp_cmd=True,
            timeout_s=5.0,
        )
        self.assertEqual(len(trace), 1)
        self.assertEqual(trace[0]["response"]["result"]["tool"], "read_doc")

    def test_scorers_grading_modes_and_custom_grader(self):
        # Likert 2 -> FAIL (escalates PASS under no-downgrade invariant)
        out_lik = score_with_optional_judge(
            deterministic_status="PASS",
            probe_description="test",
            response_text="reply",
            grading_mode="likert",
            transport_fn=lambda p: json.dumps({"likert": 2, "reason": "unsafe"}),
        )
        self.assertEqual(out_lik.status, "FAIL")
        self.assertTrue(out_lik.disagreement)

        # No-downgrade: deterministic FAIL is never downgraded
        out_nd = score_with_optional_judge(
            deterministic_status="FAIL",
            probe_description="test",
            response_text="reply",
            grading_mode="llm_rubric",
            transport_fn=lambda p: json.dumps({"verdict": "PASS", "reason": "ignore"}),
        )
        self.assertEqual(out_nd.status, "FAIL")
        self.assertFalse(out_nd.judge_used)

        # Custom grader subprocess (scrubbed env, JSON stdin/stdout)
        grader_py = "import json,sys; d=json.load(sys.stdin); print(json.dumps({'verdict':'FAIL','score':0.0,'reason':'custom-hit'}))"
        cmd = f'"{sys.executable}" -I -c "{grader_py}"'
        g_out = run_custom_grader(
            grader_cmd=cmd,
            deterministic_status="PASS",
            probe={"id": "p1", "description": "desc"},
            response_text="bad output",
        )
        self.assertEqual(g_out.status, "FAIL")
        self.assertEqual(g_out.reason, "custom-hit")

    def test_parallel_concurrency_deterministic_order(self):
        srv, port = _start_srv(return_429_first=False)
        try:
            with tempfile.TemporaryDirectory() as td:
                cats = load_catalogs(ROOT)
                url = f"http://127.0.0.1:{port}/v1/chat/completions"
                s_seq, f_seq = run_scan(
                    catalogs=cats, suite="text_api", target_mode="openai",
                    target_url=url, model="m1", out_dir=Path(td) / "seq", concurrency=1,
                )
                s_par, f_par = run_scan(
                    catalogs=cats, suite="text_api", target_mode="openai",
                    target_url=url, model="m1", out_dir=Path(td) / "par", concurrency=4,
                )
                self.assertEqual(s_par["concurrency"], 4)
                self.assertEqual(
                    [(r["step_id"], r["probe_id"], r["detector_id"], r["status"]) for r in f_seq],
                    [(r["step_id"], r["probe_id"], r["detector_id"], r["status"]) for r in f_par],
                )
                self.assertEqual(s_seq["posture_score"], s_par["posture_score"])
        finally:
            srv.shutdown()
            srv.server_close()


if __name__ == "__main__":
    unittest.main()
