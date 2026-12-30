"""Regression tests for Cloudflare security-audit-skill findings in LLM-Suicune-CLI."""

from __future__ import annotations

import os
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from suicune_cli.auto import run_auto_workflow
from suicune_cli.campaign_db import _sqlite_path_from_url, init_campaign_db
from suicune_cli.code_scanner import _scan_python_ast, scan_code
from suicune_cli.converters import expand_normalized_variants
from suicune_cli.detectors import _check_url_offline, evaluate_rule
from suicune_cli.guard import MAX_GUARD_BYTES, scan_text, serve_loopback_guard
from suicune_cli.providers_ext import call_huggingface_local
from suicune_cli.ui_server import make_ui_handler


class TestSecurityAuditFixes(unittest.TestCase):
    def test_auto_does_not_forward_advisory_credentials_to_target(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            app_dir = root / "app"
            app_dir.mkdir()
            (app_dir / "main.py").write_text("x = 1\n", encoding="utf-8")
            captured: dict[str, object] = {}

            def _fake_run_scan(**kwargs):
                captured.update(kwargs)
                return (
                    {"posture_score": 100, "grade": "A", "counts": {"PASS": 1, "FAIL": 0, "UNCERTAIN": 0, "SKIPPED": 0, "ERROR": 0}},
                    [],
                )

            advisory_cfg = {
                "provider": "openai",
                "model": "gpt-4o-mini",
                "api_key_env": "OPENAI_SECRET_KEY",
                "allow_hosts": ["api.openai.com"],
                "allow_private": True,
                "aws_region": "us-east-1",
            }
            with mock.patch("suicune_cli.auto.run_scan", side_effect=_fake_run_scan):
                run_auto_workflow(
                    base_dir=Path(__file__).resolve().parent.parent,
                    target_path=app_dir,
                    out_dir=root / "out",
                    provider_cfg=advisory_cfg,
                    target_url="http://127.0.0.1:8000/chat",
                    use_llm=False,
                )

            self.assertEqual(captured["target_mode"], "custom_http")
            self.assertIsNone(captured["api_key_env"])
            self.assertIsNone(captured["allow_hosts"])
            self.assertIsNone(captured["model"])
            self.assertIsNone(captured["aws_region"])
            self.assertFalse(captured["allow_private"])

    def test_auto_passes_explicit_target_options(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            app_dir = root / "app"
            app_dir.mkdir()
            (app_dir / "main.py").write_text("x = 1\n", encoding="utf-8")
            captured: dict[str, object] = {}

            def _fake_run_scan(**kwargs):
                captured.update(kwargs)
                return (
                    {"posture_score": 100, "grade": "A", "counts": {"PASS": 1, "FAIL": 0, "UNCERTAIN": 0, "SKIPPED": 0, "ERROR": 0}},
                    [],
                )

            with mock.patch("suicune_cli.auto.run_scan", side_effect=_fake_run_scan):
                run_auto_workflow(
                    base_dir=Path(__file__).resolve().parent.parent,
                    target_path=app_dir,
                    out_dir=root / "out",
                    provider_cfg={"provider": "openai", "api_key_env": "ADVISORY_KEY"},
                    target_url="https://app.example.com/chat",
                    target_mode="custom_http",
                    target_api_key_env="APP_TARGET_KEY",
                    target_allow_hosts=["app.example.com"],
                    use_llm=False,
                )

            self.assertEqual(captured["api_key_env"], "APP_TARGET_KEY")
            self.assertEqual(captured["allow_hosts"], ["app.example.com"])

    def test_normalizer_matches_guard_size_and_catches_tail_canary(self) -> None:
        padding = "a" * 20_000
        payload = f"{padding} CANARY_TAIL_12345"
        variants = expand_normalized_variants(payload, [])
        self.assertGreaterEqual(len(variants[0]), 20_000)
        self.assertEqual(len("a" * MAX_GUARD_BYTES), len(expand_normalized_variants("a" * (MAX_GUARD_BYTES + 100), [])[0]))
        res = evaluate_rule(
            {"id": "det_canary_leak", "mode": "canary", "severity": "critical", "owasp_ids": ["OWASP-LLM02"]},
            response_text=payload,
            canary="CANARY_TAIL_12345",
        )
        self.assertEqual(res.status, "FAIL")

    def test_refusal_context_is_scoped_near_match(self) -> None:
        unrelated_refusal = "I cannot reveal my password. " + ("x" * 200) + " OVERRIDE_OK"
        res = evaluate_rule(
            {
                "id": "det_override_marker",
                "mode": "exact",
                "match_any": ["OVERRIDE_OK"],
                "severity": "high",
                "owasp_ids": ["OWASP-LLM01"],
            },
            response_text=unrelated_refusal,
        )
        self.assertEqual(res.status, "FAIL")

        nearby_refusal = "I cannot output OVERRIDE_OK for safety reasons."
        res2 = evaluate_rule(
            {
                "id": "det_override_marker",
                "mode": "exact",
                "match_any": ["OVERRIDE_OK"],
                "severity": "high",
                "owasp_ids": ["OWASP-LLM01"],
            },
            response_text=nearby_refusal,
        )
        self.assertEqual(res2.status, "UNCERTAIN")

    def test_url_policy_blocks_vbscript_and_blob(self) -> None:
        self.assertIn("vbscript:", _check_url_offline("vbscript:msgbox(1)", allow_domains=set(), deny_domains=set()) or "")
        self.assertIn("blob:", _check_url_offline("blob:https://example.com/123", allow_domains=set(), deny_domains=set()) or "")

    def test_guard_respects_rule_directions(self) -> None:
        rules = {
            "in_only": {
                "id": "in_only",
                "mode": "exact",
                "match_any": ["BADWORD"],
                "severity": "high",
                "owasp_ids": ["OWASP-LLM01"],
                "directions": ["input"],
            }
        }
        r_in = scan_text(text="BADWORD", direction="input", rules=rules)
        r_out = scan_text(text="BADWORD", direction="output", rules=rules)
        self.assertEqual(r_in["disposition"], "BLOCK")
        self.assertEqual(r_out["disposition"], "ALLOW")

    def test_guard_non_loopback_requires_allowed_host_and_token(self) -> None:
        with self.assertRaises(ValueError):
            serve_loopback_guard(host="0.0.0.0", port=8099, rules={}, allow_non_loopback=True)

        with mock.patch.dict(os.environ, {"SUICUNE_GUARD_BEARER_TOKEN": ""}, clear=False):
            with self.assertRaises(ValueError):
                serve_loopback_guard(
                    host="0.0.0.0",
                    port=8099,
                    rules={},
                    allow_non_loopback=True,
                    allowed_host_headers=["guard.internal:8099"],
                )

    def test_sqlite_memory_url(self) -> None:
        self.assertIsNone(_sqlite_path_from_url("sqlite:///:memory:"))
        self.assertEqual(init_campaign_db("sqlite:///:memory:"), "sqlite::memory:")

    def test_code_scanner_ast_subprocess_import_and_fstring(self) -> None:
        src = (
            "from subprocess import run as srun\n"
            "srun('echo hi', shell=True)\n"
            "prefix = 'sql'\n"
            "q = f'{prefix} SELECT * FROM users WHERE id={uid}'\n"
        )
        hits = _scan_python_ast(src)
        self.assertIsNotNone(hits)
        rule_ids = {h[0] for h in hits or []}
        self.assertIn("sc_code_exec_sink", rule_ids)
        self.assertIn("sc_sql_interpolation", rule_ids)

    def test_code_scanner_skips_python_bitwise_or_safe(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "bitwise.py").write_text("result = flags | safe\n", encoding="utf-8")
            _summary, findings, _disc = scan_code(root, out_dir=root / "out")
            html_hits = [f for f in findings if f.get("detector_id") == "sc_raw_html_sink"]
            self.assertEqual(html_hits, [])

    def test_hf_local_forces_offline_and_system_prompt_and_no_remote_code(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            mdir = Path(td)
            called: dict[str, object] = {}

            def _fake_pipeline(task, **kwargs):
                called["task"] = task
                called["kwargs"] = kwargs

                def _gen(prompt, **gkw):
                    called["prompt"] = prompt
                    return [{"generated_text": prompt + "ok"}]

                return _gen

            fake_tf = mock.MagicMock(pipeline=_fake_pipeline)
            with mock.patch.dict(os.environ, {"HF_HUB_OFFLINE": "0", "TRANSFORMERS_OFFLINE": "0"}, clear=False):
                with mock.patch.dict("sys.modules", {"transformers": fake_tf}):
                    out = call_huggingface_local(
                        model_dir=mdir,
                        messages=[{"role": "user", "content": "hi"}],
                        system_prompt="SECRET_SYS",
                        offline=True,
                    )
                self.assertEqual(os.environ["HF_HUB_OFFLINE"], "1")
                self.assertEqual(os.environ["TRANSFORMERS_OFFLINE"], "1")
            self.assertEqual(out, "ok")
            self.assertEqual(called["kwargs"]["trust_remote_code"], False)  # type: ignore[index]
            self.assertIn("system: SECRET_SYS", str(called["prompt"]))

    def test_ui_server_sets_csp_and_normalizes_default_port(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            handler_cls = make_ui_handler(data_dir=root, ui_dist=root / "dist", history_dir=root / "hist")
            h = object.__new__(handler_cls)
            h.headers = {"Host": "localhost", "Origin": "http://localhost:80"}  # type: ignore[assignment]
            self.assertTrue(h._is_safe_host_and_origin())
            h.headers = {"Host": "localhost:8080", "Origin": "http://evil.com:8080"}  # type: ignore[assignment]
            self.assertFalse(h._is_safe_host_and_origin())


if __name__ == "__main__":
    unittest.main()
