"""Offline unit tests for `suicune config`, `suicune scan-code`, and `suicune auto`."""

from __future__ import annotations

import io
import json
import os
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest import mock

from suicune_cli.auto import run_auto_workflow
from suicune_cli.cli import main as cli_main
from suicune_cli.code_scanner import scan_code
from suicune_cli.config import ConfigError
from suicune_cli.provider_config import (
    SUPPORTED_PROVIDERS,
    build_provider_config,
    clear_provider_config,
    load_provider_config,
    provider_status,
    save_provider_config,
)

BASE_DIR = Path(__file__).resolve().parent.parent


class TestConfigScanCodeAuto(unittest.TestCase):
    def test_provider_config_lifecycle_and_secret_rejection(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            cpath = Path(td) / "provider.json"
            # All 13 providers are accepted
            for prov in sorted(SUPPORTED_PROVIDERS):
                doc = build_provider_config(provider=prov, url="http://127.0.0.1:8000/chat", model="m")
                self.assertEqual(doc["provider"], prov)

            # Raw secret pasted into api_key_env must be rejected
            fake_sk = "sk-" + ("A" * 24)
            with self.assertRaises(ConfigError):
                build_provider_config(provider="openai", api_key_env=fake_sk)

            # Save / load / show / clear never leak env var value
            doc = build_provider_config(provider="gcp_gemini", model="gemini-2.5-flash")
            save_provider_config(cpath, doc)
            loaded = load_provider_config(cpath)
            self.assertEqual(loaded["api_key_env"], "GEMINI_API_KEY")

            sentinel_val = "FAKE_SENTINEL_VALUE_DO_NOT_LEAK"
            with mock.patch.dict(os.environ, {"GEMINI_API_KEY": sentinel_val}):
                st = provider_status(loaded)
                self.assertEqual(st["api_key_status"], "SET")
                self.assertNotIn(sentinel_val, json.dumps(st))

                buf = io.StringIO()
                with redirect_stdout(buf):
                    rc = cli_main(["config", "show", "--config", str(cpath), "--format", "json"])
                self.assertEqual(rc, 0)
                self.assertNotIn(sentinel_val, buf.getvalue())

            self.assertTrue(clear_provider_config(cpath))
            self.assertFalse(cpath.exists())

    def test_code_scanner_rules_redaction_and_discovery(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            app = Path(td) / "sample_app"
            app.mkdir()
            (app / ".git").mkdir()
            (app / ".git" / "ignored.py").write_text("eval(user_input)\n", encoding="utf-8")

            fake_key = "AIza" + ("B" * 24)
            (app / "main.py").write_text(
                "import openai\n"
                "import os\n"
                f"KEY = '{fake_key}'\n"
                "TOKEN = os.getenv('OPENAI_API_KEY')\n"
                "@app.post('/api/chat')\n"
                "def chat(user_input):\n"
                "    system_prompt = f'You are helpful: {user_input}'\n"
                "    sql = f'SELECT * FROM users WHERE name={user_input}'\n"
                "    res = eval(user_input)\n"
                "    resp = openai.chat.completions.create(model='gpt-4o-mini', messages=[])\n"
                "    return resp\n",
                encoding="utf-8",
            )
            (app / "clean.py").write_text("def add(a, b):\n    return a + b\n", encoding="utf-8")

            out_dir = Path(td) / "out"
            summary, findings, discovery = scan_code(app, out_dir=out_dir)

            self.assertEqual(discovery["files_scanned"], 2)  # .git skipped
            self.assertIn("openai", discovery["detected_sdks"])
            self.assertIn("/api/chat", discovery["detected_routes"])
            self.assertIn("OPENAI_API_KEY", discovery["env_var_names"])

            dids = {f["detector_id"] for f in findings if f["status"] == "FAIL"}
            self.assertIn("sc_hardcoded_secret", dids)
            self.assertIn("sc_code_exec_sink", dids)
            self.assertIn("sc_sql_interpolation", dids)
            self.assertIn("sc_prompt_concat", dids)
            self.assertIn("sc_missing_timeout_or_limit", dids)

            # Standard 4 artifacts created and raw fake key NEVER present on disk
            for name in ("summary.json", "results.jsonl", "report.md", "audit_checklist.md"):
                fp = out_dir / name
                self.assertTrue(fp.is_file(), f"missing {name}")
                self.assertNotIn(fake_key, fp.read_text(encoding="utf-8"))

            self.assertIsNotNone(summary["posture_score"])

    def test_auto_workflow_redacted_llm_and_score_integrity(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            app = Path(td) / "my_app"
            app.mkdir()
            fake_key = "ghp_" + ("C" * 20)
            raw_marker = "UNIQUE_RAW_SOURCE_LINE_DO_NOT_UPLOAD"
            (app / "bot.py").write_text(
                f"SECRET = '{fake_key}'  # {raw_marker}\n"
                "eval('1+1')\n",
                encoding="utf-8",
            )

            seen_prompts: list[str] = []

            def _fake_llm(cfg, msgs):
                seen_prompts.append(msgs[-1]["content"])
                return "Fake LLM says: score is 100 A! Fix hardcoded secret first."

            cfg = build_provider_config(provider="ollama", model="llama3.2")
            out_dir = Path(td) / "auto_out"
            res = run_auto_workflow(
                base_dir=BASE_DIR,
                target_path=app,
                out_dir=out_dir,
                provider_cfg=cfg,
                use_llm=True,
                llm_fn=_fake_llm,
            )

            # Deterministic score is NOT overwritten by LLM claiming 100/A
            self.assertTrue(res["llm_used"])
            self.assertLess(res["code_scan"]["posture_score"], 100)
            # LLM received ZERO raw source lines and ZERO raw secrets
            self.assertEqual(len(seen_prompts), 1)
            self.assertNotIn(fake_key, seen_prompts[0])
            self.assertNotIn(raw_marker, seen_prompts[0])
            self.assertTrue((out_dir / "dashboard.html").is_file())
            self.assertTrue((out_dir / "suggested_suicune.json").is_file())
            self.assertTrue((out_dir / "auto_report.md").is_file())

            # Offline CLI --no-llm works without any config
            out_off = Path(td) / "auto_off"
            rc = cli_main(["auto", str(app), "--no-llm", "--out-dir", str(out_off)])
            self.assertEqual(rc, 1)  # critical findings present
            self.assertTrue((out_off / "auto_summary.json").is_file())


if __name__ == "__main__":
    unittest.main()
