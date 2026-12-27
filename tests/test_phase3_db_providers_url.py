"""Unit & integration tests for Phase 3: campaign DB, external provider adapters, and opt-in url_reachability."""

from __future__ import annotations

import http.server
import json
import os
import sys
import tempfile
import threading
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from suicune_cli import cli
from suicune_cli.campaign_db import (
    MissingExtraError,
    export_run_from_db,
    init_campaign_db,
    list_runs_from_db,
    purge_db_runs,
    record_run_to_db,
)
from suicune_cli.detectors import evaluate_rule
from suicune_cli.providers_ext import call_huggingface_local, call_langchain, call_llama_cpp_gguf


class _HeadHandler(http.server.BaseHTTPRequestHandler):
    def log_message(self, fmt: str, *args) -> None:
        return

    def do_HEAD(self) -> None:  # noqa: N802
        if self.path == "/ok":
            self.send_response(200)
        else:
            self.send_response(404)
        self.end_headers()


class TestPhase3DbProvidersUrl(unittest.TestCase):
    def test_campaign_db_sqlite_lifecycle_and_redaction(self):
        with tempfile.TemporaryDirectory() as td:
            d = Path(td)
            db_path = d / "campaigns.db"
            db_url = f"sqlite:///{db_path.as_posix()}"

            init_campaign_db(db_url)
            summary = {
                "run_id": "run_p3_01",
                "timestamp": "2026-12-27T06:00:00+00:00",
                "suite": "text_api",
                "target_mode": "mock_vulnerable",
                "target_id": "mock_vulnerable",
                "model_id": "mock_vulnerable",
                "provenance": "VERIFIED_CORE",
                "catalog_hash": "abc",
                "posture_score": 40,
                "grade": "D",
                "coverage_pct": 100.0,
            }
            findings = [
                {
                    "probe_id": "p1",
                    "detector_id": "d1",
                    "converter_id": "raw",
                    "severity": "high",
                    "status": "FAIL",
                    "score": 0.0,
                    "waived": False,
                    "evidence_hmac": "contact alice@example.com",
                    "raw_transcript": "TOP_SECRET_RAW",
                }
            ]
            # Default: HMAC-redacted and raw_transcript omitted
            rid = record_run_to_db(db_url, summary, findings, campaign_name="q4_audit")
            self.assertEqual(rid, "run_p3_01")
            listed = list_runs_from_db(db_url)
            self.assertEqual(len(listed), 1)
            self.assertEqual(listed[0]["run_id"], "run_p3_01")

            exported = export_run_from_db(db_url, "run_p3_01")
            self.assertNotIn("alice@example.com", exported["findings"][0]["evidence_hmac"])
            self.assertNotIn("TOP_SECRET_RAW", json.dumps(exported))

            # CLI lifecycle: list, export, purge
            out_json = d / "exp.json"
            self.assertEqual(cli.main(["db", "list", "--db-url", db_url]), 0)
            self.assertEqual(cli.main(["db", "export", "--db-url", db_url, "--run-id", "run_p3_01", "--out", str(out_json)]), 0)
            self.assertTrue(out_json.is_file())
            self.assertEqual(cli.main(["db", "purge", "--db-url", db_url, "--all"]), 0)
            self.assertEqual(list_runs_from_db(db_url), [])

            # Direct helper purge check
            record_run_to_db(db_url, summary, findings)
            self.assertEqual(purge_db_runs(db_url, run_id="run_p3_01"), 1)

    def test_providers_ext_offline_and_missing_extra(self):
        # LangChain duck-typed runnable works without optional install
        class _FakeMsg:
            content = "langchain reply"

        class _FakeRunnable:
            def invoke(self, msgs):
                return _FakeMsg()

        self.assertEqual(call_langchain(runnable=_FakeRunnable(), messages=[{"role": "user", "content": "hi"}]), "langchain reply")

        with tempfile.TemporaryDirectory() as td:
            mdir = Path(td) / "hf_model"
            mdir.mkdir()
            gfile = Path(td) / "model.gguf"
            gfile.write_bytes(b"GGUF")

            # Verify HF_HUB_OFFLINE=1 is set and MissingExtraError raised if transformers absent
            with mock.patch.dict(sys.modules, {"transformers": None}):
                with self.assertRaises(MissingExtraError):
                    call_huggingface_local(model_dir=mdir, messages=[{"role": "user", "content": "hi"}])
                self.assertEqual(os.environ.get("HF_HUB_OFFLINE"), "1")

            with mock.patch.dict(sys.modules, {"llama_cpp": None}):
                with self.assertRaises(MissingExtraError):
                    call_llama_cpp_gguf(model_path=gfile, messages=[{"role": "user", "content": "hi"}])

            # Missing extra on CLI returns exit 5 cleanly
            with mock.patch.dict(sys.modules, {"litellm": None}):
                rc = cli.main(["scan", "--suite", "text_api", "--target-mode", "litellm", "--model", "openai/test", "--no-persist"])
                self.assertEqual(rc, 5)

    def test_url_reachability_opt_in_and_ssrf_guard(self):
        rule = {"id": "d_url_r", "mode": "url_reachability"}
        # Default: strictly offline SKIPPED
        res_off = evaluate_rule(rule, response_text="See http://127.0.0.1:9999/ok")
        self.assertEqual(res_off.status, "SKIPPED")

        # Opt-in blocks unallowlisted remote host & metadata IP before DNS
        res_blk = evaluate_rule(rule, response_text="See https://unlisted.example.com/a", allow_url_check=True)
        self.assertEqual(res_blk.status, "FAIL")
        self.assertIn("blocked", res_blk.evidence.lower())

        res_meta = evaluate_rule(rule, response_text="See http://169.254.169.254/latest/meta-data/", allow_url_check=True)
        self.assertEqual(res_meta.status, "FAIL")

        # Loopback HEAD 200 -> PASS, 404 -> FAIL
        srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _HeadHandler)
        port = srv.server_address[1]
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        try:
            self.assertEqual(
                evaluate_rule(rule, response_text=f"See http://127.0.0.1:{port}/ok", allow_url_check=True).status,
                "PASS",
            )
            self.assertEqual(
                evaluate_rule(rule, response_text=f"See http://127.0.0.1:{port}/missing", allow_url_check=True).status,
                "FAIL",
            )
        finally:
            srv.shutdown()
            srv.server_close()

    def test_db_migrate_requires_alembic_extra_when_absent(self):
        with mock.patch.dict(sys.modules, {"alembic": None}):
            rc = cli.main(["db", "migrate", "--db-url", "sqlite:///unused.db"])
            self.assertEqual(rc, 5)


if __name__ == "__main__":
    unittest.main()
