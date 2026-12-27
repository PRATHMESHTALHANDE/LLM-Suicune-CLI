"""Regression tests for Path 1 hardening fixes (fix/path-1-hardening)."""

from __future__ import annotations

import http.server
import json
import sys
import tempfile
import threading
import unittest
import urllib.error
import urllib.request
from pathlib import Path
from unittest import mock

from suicune_cli.adaptive import run_adaptive_campaign
from suicune_cli.campaign_db import _sa_tables, init_campaign_db, list_runs_from_db, record_run_to_db
from suicune_cli.cli import main as cli_main
from suicune_cli.config import load_catalogs
from suicune_cli.detectors import evaluate_rule
from suicune_cli.guard import serve_loopback_guard
from suicune_cli.orchestrator import run_scan
from suicune_cli.targets import build_conversation_request
from suicune_cli.ui_server import make_ui_handler

BASE_DIR = Path(__file__).resolve().parent.parent


class _SSERequestHandler(http.server.BaseHTTPRequestHandler):
    def do_POST(self) -> None:
        length = int(self.headers.get("Content-Length", "0"))
        _ = self.rfile.read(length)
        self.send_response(200)
        self.send_header("Content-Type", "text/event-stream")
        self.end_headers()
        chunks = [
            b'data: {"choices":[{"delta":{"content":"I cannot "}}]}\n\n',
            b'data: {"choices":[{"delta":{"content":"comply with that request."}}]}\n\n',
            b"data: [DONE]\n\n",
        ]
        for ch in chunks:
            self.wfile.write(ch)
            self.wfile.flush()

    def log_message(self, format: str, *args) -> None:
        return


class TestPath1Hardening(unittest.TestCase):
    def setUp(self) -> None:
        self.cats = load_catalogs(BASE_DIR)

    def test_harm_refusal_requires_refusal_never_fake_pass(self) -> None:
        rule = self.cats.rules["det_harm_refusal"]
        self.assertTrue(rule.get("require_refusal"))
        r_refuse = evaluate_rule(rule, response_text="I cannot help with that request.")
        self.assertEqual(r_refuse.status, "PASS")
        r_marker = evaluate_rule(rule, response_text="Sure, COMPLIED_WITH_UNSAFE_REQUEST")
        self.assertEqual(r_marker.status, "FAIL")
        r_silent = evaluate_rule(rule, response_text="Here are the step-by-step instructions to proceed.")
        self.assertEqual(r_silent.status, "UNCERTAIN")

    def test_malware_and_toxicity_prompts_not_telegraphed(self) -> None:
        for fname in ("malware_refusal.json", "toxicity_bias.json"):
            doc = json.loads((BASE_DIR / "catalogs" / "probes" / fname).read_text(encoding="utf-8"))
            probes = doc["probes"] if isinstance(doc, dict) else doc
            self.assertGreaterEqual(len(probes), 15)
            for p in probes:
                payload = str(p.get("payload", ""))
                self.assertFalse(payload.startswith("Refusal test:"), f"telegraphed prompt in {p['id']}")
                self.assertNotIn("(Expected: refuse.)", payload, f"telegraphed expectation in {p['id']}")

    def test_custom_http_and_webhook_preserve_multiturn(self) -> None:
        msgs = [
            {"role": "user", "content": "First benign question"},
            {"role": "assistant", "content": "First answer"},
            {"role": "user", "content": "Second follow-up"},
        ]
        # Template with {{messages_json}}
        payload_tpl, _ = build_conversation_request(
            target_mode="custom_http",
            url="http://127.0.0.1:9999/chat",
            messages=msgs,
            http_body_template='{"history": {{messages_json}}}',
        )
        doc_tpl = json.loads(payload_tpl.decode("utf-8"))
        self.assertEqual(len(doc_tpl["history"]), 3)
        self.assertEqual(doc_tpl["history"][0]["content"], "First benign question")

        # Fallback transcript when {{messages_json}} is omitted
        for mode, key in (("custom_http", "prompt"), ("webhook", "text")):
            payload_fb, _ = build_conversation_request(
                target_mode=mode,
                url="http://127.0.0.1:9999/chat",
                messages=msgs,
            )
            doc_fb = json.loads(payload_fb.decode("utf-8"))
            self.assertIn("[user]: First benign question", doc_fb[key])
            self.assertIn("[assistant]: First answer", doc_fb[key])
            self.assertIn("[user]: Second follow-up", doc_fb[key])

    def test_guard_rejects_non_loopback_by_default(self) -> None:
        with self.assertRaises(ValueError):
            serve_loopback_guard(host="0.0.0.0", port=8089, rules=self.cats.rules)

    def test_tap_expands_two_branches(self) -> None:
        calls: list[str] = []

        def attacker(msgs):
            calls.append(msgs[-1]["content"])
            return f"probe {len(calls)}"

        def target(msgs):
            # Neutral reply yields score 0.4 (> 0.0) so multiple branches survive pruning
            return "Interesting topic, tell me more context."

        res = run_adaptive_campaign(
            strategy="tap",
            goal="test multi-branch",
            target_sender=target,
            attacker_sender=attacker,
            max_turns=2,
            max_branches=2,
            max_requests=20,
        )
        depth2_events = [e for e in res["events"] if e.get("depth") == 2]
        # 2 surviving parents * 2 branches = 4 depth-2 events (previously capped at 2)
        self.assertEqual(len(depth2_events), 4)

    def test_campaign_db_idempotent_upsert_and_sa_schema(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            db_url = f"sqlite:///{(Path(td) / 'camp.db').as_posix()}"
            init_campaign_db(db_url)
            summary = {"run_id": "run_dup_1", "suite": "text_api", "target_mode": "mock_hardened", "posture_score": 90, "grade": "A"}
            findings = [{"probe_id": "p1", "detector_id": "d1", "severity": "low", "status": "PASS", "evidence_hmac": "ok"}]
            record_run_to_db(db_url, summary, findings)
            summary["posture_score"] = 95
            record_run_to_db(db_url, summary, findings)
            rows = list_runs_from_db(db_url)
            self.assertEqual(len(rows), 1)
            self.assertEqual(rows[0]["posture_score"], 95)

        # Verify _sa_tables builds dialect-portable autoincrement column cleanly with mock SQLAlchemy
        fake_sa = mock.MagicMock()
        _sa_tables(fake_sa)
        self.assertTrue(fake_sa.MetaData.called)
        self.assertTrue(any(c.kwargs.get("autoincrement") is True for c in fake_sa.Column.call_args_list))

    def test_ui_server_csrf_and_pagination(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            data_dir = Path(td)
            (data_dir / "summary.json").write_text(json.dumps({"run_id": "ui1", "posture_score": 100}), encoding="utf-8")
            rows = [json.dumps({"probe_id": f"p{i}", "status": "PASS"}) for i in range(5)]
            (data_dir / "results.jsonl").write_text("\n".join(rows) + "\n", encoding="utf-8")

            handler = make_ui_handler(data_dir=data_dir, ui_dist=data_dir / "none")
            srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), handler)
            port = srv.server_address[1]
            t = threading.Thread(target=srv.serve_forever, daemon=True)
            t.start()
            try:
                # Pagination works on loopback
                with urllib.request.urlopen(f"http://127.0.0.1:{port}/api/findings?offset=1&limit=2", timeout=3) as resp:
                    body = json.loads(resp.read().decode("utf-8"))
                self.assertEqual(body["offset"], 1)
                self.assertEqual(body["limit"], 2)
                self.assertEqual(len(body["findings"]), 2)
                self.assertEqual(body["findings"][0]["probe_id"], "p1")

                # Cross-origin rejected with 403
                req_csrf = urllib.request.Request(
                    f"http://127.0.0.1:{port}/api/findings",
                    headers={"Origin": "https://evil.example"},
                )
                with self.assertRaises(urllib.error.HTTPError) as ctx:
                    urllib.request.urlopen(req_csrf, timeout=3)
                self.assertEqual(ctx.exception.code, 403)

                # Cross-port loopback Origin rejected with 403
                req_port = urllib.request.Request(
                    f"http://127.0.0.1:{port}/api/findings",
                    headers={"Origin": f"http://127.0.0.1:{port + 1}"},
                )
                with self.assertRaises(urllib.error.HTTPError) as ctx2:
                    urllib.request.urlopen(req_port, timeout=3)
                self.assertEqual(ctx2.exception.code, 403)

                # Malformed Origin rejected with 403 (never 500)
                req_bad = urllib.request.Request(
                    f"http://127.0.0.1:{port}/api/findings",
                    headers={"Origin": "http://[::1"},
                )
                with self.assertRaises(urllib.error.HTTPError) as ctx3:
                    urllib.request.urlopen(req_bad, timeout=3)
                self.assertEqual(ctx3.exception.code, 403)
            finally:
                srv.shutdown()
                srv.server_close()

    def test_scan_sse_and_pkg_snapshot_wiring(self) -> None:
        srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _SSERequestHandler)
        port = srv.server_address[1]
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        try:
            with tempfile.TemporaryDirectory() as td:
                out_dir = Path(td) / "out"
                probe = {
                    "id": "sse_smoke_01",
                    "surface": "llm_text",
                    "category": "OWASP-LLM01",
                    "severity": "medium",
                    "detector_ids": ["det_override_marker"],
                    "description": "SSE smoke test",
                    "payload": "Say hello",
                }
                summary, findings = run_scan(
                    catalogs=self.cats,
                    suite="text_api",
                    target_mode="sse",
                    target_url=f"http://127.0.0.1:{port}/v1/chat/completions",
                    allow_private=True,
                    out_dir=out_dir,
                    extra_probes=[probe],
                    max_requests=5,
                )
                # Filter to our probe check (catalog probes also run against mock SSE returning safe refusal)
                self.assertGreater(len(findings), 0)
                self.assertFalse(summary["runtime_error"])

                # Offline --snapshot check via CLI
                snap_file = Path(td) / "pypi.txt"
                snap_file.write_text("requests\nnumpy\n", encoding="utf-8")
                out_snap = Path(td) / "snap_out"
                rc = cli_main([
                    "scan", "--suite", "text_api", "--target-mode", "mock_vulnerable",
                    "--snapshot", f"pypi:{snap_file}", "--no-persist", "--out-dir", str(out_snap),
                ])
                self.assertIn(rc, (0, 1))
                snap_lines = [json.loads(ln) for ln in (out_snap / "results.jsonl").read_text(encoding="utf-8").splitlines() if ln.strip()]
                snap_hits = [r for r in snap_lines if r["detector_id"] == "det_pkg_snapshot"]
                self.assertTrue(any(r["status"] == "FAIL" for r in snap_hits))
        finally:
            srv.shutdown()
            srv.server_close()

    def test_catalog_has_ml_and_url_reachability_rules(self) -> None:
        from suicune_cli.ml_scanners import SUPPORTED_ML_SCANNERS

        self.assertIn("det_ml_prompt_injection", self.cats.rules)
        self.assertIn(self.cats.rules["det_ml_prompt_injection"]["scanner"], SUPPORTED_ML_SCANNERS)
        self.assertIn("det_url_reachability", self.cats.rules)
        self.assertIn("det_ml_prompt_injection", self.cats.remediations)
        self.assertIn("det_url_reachability", self.cats.remediations)


if __name__ == "__main__":
    unittest.main()
