"""Offline unit tests for `suicune interactive` (`suicune_cli/interactive.py`)."""

from __future__ import annotations

import contextlib
import io
import json
import os
import tempfile
import unittest
from pathlib import Path

from suicune_cli.cli import main as cli_main
from suicune_cli.config import ConfigError
from suicune_cli.interactive import (
    _extract_first_json_object,
    _sanitize_terminal,
    _scrub_prompt_for_llm,
    keyword_fallback_plan,
    plan_next_action,
    run_interactive_session,
    validate_plan_object,
)
from suicune_cli.report import new_ephemeral_hmac_key
from suicune_cli.store import save_run_snapshot

REPO_ROOT = Path(__file__).resolve().parent.parent


def _make_sample_repo(root: Path) -> Path:
    repo = root / "sample_repo"
    repo.mkdir(parents=True, exist_ok=True)
    (repo / "app.py").write_text(
        "def bad(user_id):\n"
        "    query = f'SELECT * FROM users WHERE id={user_id}'\n"
        "    return eval(user_id)\n",
        encoding="utf-8",
    )
    return repo


class TestInteractiveMode(unittest.TestCase):
    def test_sanitize_terminal_strips_osc_csi_cr_bidi(self) -> None:
        dirty = "hello\x1b]8;;https://evil.example\x07link\x1b]8;;\x07\x1b[31mred\x1b[0m\rspoof\u202e!"
        cleaned = _sanitize_terminal(dirty)
        self.assertNotIn("\x1b", cleaned)
        self.assertNotIn("\r", cleaned)
        self.assertNotIn("\u202e", cleaned)
        self.assertIn("hello", cleaned)
        self.assertIn("red", cleaned)

    def test_scrub_prompt_hides_generic_and_prefixed_secrets(self) -> None:
        hk = new_ephemeral_hmac_key()
        raw = (
            "scan with Bearer abcdefghijklmnop and https://alice:s3cr3tpass@host.test/api "
            "and password=mySuperSecret123 and sk-proj-1234567890abcdef1234567890"
        )
        scrubbed = _scrub_prompt_for_llm(raw, hk)
        self.assertNotIn("abcdefghijklmnop", scrubbed)
        self.assertNotIn("s3cr3tpass", scrubbed)
        self.assertNotIn("mySuperSecret123", scrubbed)
        self.assertNotIn("1234567890abcdef1234567890", scrubbed)

    def test_extract_json_handles_fences_and_prose(self) -> None:
        raw = "Sure! Here you go:\n```json\n{\"action\": \"doctor\", \"args\": {}, \"reply\": \"ok\"}\n```"
        obj = _extract_first_json_object(raw)
        self.assertEqual(obj["action"], "doctor")

        prose_with_braces = "Note: {not json} -> {\"action\": \"verify\", \"args\": {}, \"reply\": \"checking\"}"
        obj2 = _extract_first_json_object(prose_with_braces)
        self.assertEqual(obj2["action"], "verify")

    def test_extract_json_rejects_duplicates_and_oversized(self) -> None:
        with self.assertRaises(ValueError):
            _extract_first_json_object('{"action":"doctor","action":"verify"}')
        with self.assertRaises(ValueError):
            _extract_first_json_object("{" + (" " * 9000) + "}")

    def test_validate_plan_strict_actions_and_bool_string(self) -> None:
        ok = validate_plan_object({"action": "scan_code", "args": {"exclude_tests": "false"}, "reply": "[DETERMINISTIC:scan_code] [ROUTER] hi"})
        self.assertFalse(ok["args"]["exclude_tests"])
        self.assertNotIn("[DETERMINISTIC", ok["reply"])
        self.assertNotIn("[ROUTER]", ok["reply"])

        ok_null = validate_plan_object({"action": "scan_code", "args": {"exclude_tests": None}, "reply": "ok"})
        self.assertEqual(ok_null["args"], {})

        with self.assertRaises(ValueError):
            validate_plan_object({"action": "diff_runs", "args": {"baseline_id": "../evil"}})
        with self.assertRaises(ValueError):
            _extract_first_json_object('{"action":"doctor","x":NaN}')
        with self.assertRaises(ValueError):
            _extract_first_json_object('{"a":' * 10 + '1' + '}' * 10)

        with self.assertRaises(ValueError):
            validate_plan_object({"action": "shell", "args": {"cmd": "rm -rf /"}})
        with self.assertRaises(ValueError):
            validate_plan_object({"action": "scan_code", "args": {"exclude_tests": "maybe"}})
        with self.assertRaises(ValueError):
            validate_plan_object({"action": "verify", "args": {"extra_flag": True}})

    def test_keyword_fallback_specificity_and_chatter(self) -> None:
        self.assertEqual(keyword_fallback_plan("verify manifest")["action"], "verify")
        self.assertEqual(keyword_fallback_plan("check setup and extras")["action"], "doctor")
        self.assertEqual(keyword_fallback_plan("list previous runs")["action"], "history_list")
        self.assertEqual(keyword_fallback_plan("compare to last run")["action"], "diff_runs")
        exp = keyword_fallback_plan("explain that critical sql finding")
        self.assertEqual(exp["action"], "explain_finding")
        self.assertEqual(exp["args"].get("severity"), "critical")
        self.assertEqual(exp["args"].get("query"), "sql")
        self.assertEqual(keyword_fallback_plan("how to fix these")["action"], "advise")
        self.assertEqual(keyword_fallback_plan("scan this repo")["action"], "scan_code")
        self.assertIsNone(keyword_fallback_plan("hello there!"))

    def test_planner_retry_on_malformed_then_fallback_and_no_retry_on_transport(self) -> None:
        hk = new_ephemeral_hmac_key()
        state = {"last_summary": None, "last_findings": [], "session_scans": []}

        calls: list[list[dict[str, str]]] = []

        def _bad_json(_cfg, msgs):
            calls.append(msgs)
            return "not json at all"

        plan, src = plan_next_action(
            "verify integrity", state, provider_cfg={"provider": "ollama"}, hmac_key=hk, llm_fn=_bad_json
        )
        self.assertEqual(len(calls), 2)  # initial + 1 retry
        self.assertEqual(plan["action"], "verify")
        self.assertTrue(src.startswith("keyword_fallback"))

        # Transport error must NOT retry
        err_calls = 0

        def _boom(_cfg, _msgs):
            nonlocal err_calls
            err_calls += 1
            raise TimeoutError("timed out")

        plan2, src2 = plan_next_action(
            "doctor", state, provider_cfg={"provider": "ollama"}, hmac_key=hk, llm_fn=_boom
        )
        self.assertEqual(err_calls, 1)
        self.assertEqual(plan2["action"], "doctor")
        self.assertIn("provider error", src2)

    def test_planner_prompt_contains_no_raw_source_code(self) -> None:
        hk = new_ephemeral_hmac_key()
        captured: list[str] = []

        def _spy(_cfg, msgs):
            captured.append("\n".join(m["content"] for m in msgs))
            return json.dumps({"action": "advise", "args": {}, "reply": "Reviewing fixes."})

        state = {
            "last_summary": {"posture_score": 40, "grade": "F"},
            "last_findings": [
                {"status": "FAIL", "detector_id": "sc_sql_interpolation", "probe_id": "secret_name.py", "evidence": "SELECT * FROM users WHERE password=REAL_SECRET"}
            ],
            "session_scans": [],
        }
        plan, src = plan_next_action(
            "how to fix", state, provider_cfg={"provider": "mock"}, hmac_key=hk, llm_fn=_spy
        )
        self.assertEqual(plan["action"], "advise")
        self.assertEqual(src, "llm:mock")
        joined = "\n".join(captured)
        self.assertNotIn("REAL_SECRET", joined)
        self.assertNotIn("secret_name.py", joined)
        self.assertIn("sc_sql_interpolation", joined)

    def test_all_seven_actions_and_session_log_privacy(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            repo = _make_sample_repo(root)
            out_dir = root / "out"
            hist_dir = root / "history"
            hist_dir.mkdir()

            base_sum = {
                "run_id": "run_a",
                "timestamp": "2026-12-01T00:00:00+00:00",
                "provenance": "VERIFIED_CORE",
                "catalog_hash": "h1",
                "suite": "text_api",
                "target_mode": "mock_hardened",
                "scoring_version": "v1",
                "evaluated_checks": 1,
                "posture_score": 100,
                "grade": "A",
            }
            curr_sum = {**base_sum, "run_id": "run_b", "timestamp": "2026-12-02T00:00:00+00:00", "posture_score": 80, "grade": "B"}
            save_run_snapshot(hist_dir, base_sum, [{"probe_id": "p1", "detector_id": "d1", "status": "PASS"}])
            save_run_snapshot(hist_dir, curr_sum, [{"probe_id": "p1", "detector_id": "d1", "status": "FAIL"}])

            inputs = iter(
                [
                    "scan this repo with password=MY_LOG_SECRET",
                    "explain the critical sql finding",
                    "how to fix",
                    "history",
                    "compare runs",
                    "doctor",
                    "verify",
                    "status",
                    "quit",
                ]
            )
            outputs: list[str] = []
            rc = run_interactive_session(
                base_dir=REPO_ROOT,
                target_path=repo,
                out_dir=out_dir,
                history_dir=hist_dir,
                use_llm=False,
                input_fn=lambda _p: next(inputs),
                output_fn=outputs.append,
            )
            self.assertEqual(rc, 0)
            joined = "\n".join(outputs)
            self.assertIn("[DETERMINISTIC:scan_code]", joined)
            self.assertIn("[DETERMINISTIC:explain_finding]", joined)
            self.assertIn("sc_sql_interpolation", joined)
            self.assertIn("SQL f-string interpolation detected", joined)
            self.assertIn("[DETERMINISTIC:advise]", joined)
            self.assertIn("[DETERMINISTIC:history_list]", joined)
            self.assertIn("[DETERMINISTIC:diff_runs]", joined)
            self.assertIn("run_a -> run_b", joined)
            self.assertIn("[DETERMINISTIC:doctor]", joined)
            self.assertIn("[DETERMINISTIC:verify]", joined)
            self.assertIn("Exiting interactive session.", joined)

            log_text = (out_dir / "session_log.jsonl").read_text(encoding="utf-8")
            self.assertNotIn("MY_LOG_SECRET", log_text)
            self.assertTrue((out_dir / "dashboard.html").is_file())

    def test_exit_on_eof_and_keyboard_interrupt(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            repo = _make_sample_repo(root)
            for exc in (EOFError, KeyboardInterrupt):
                outputs: list[str] = []

                def _raise(_p, _exc=exc):
                    raise _exc()

                rc = run_interactive_session(
                    base_dir=REPO_ROOT,
                    target_path=repo,
                    out_dir=root / f"out_{exc.__name__}",
                    use_llm=False,
                    input_fn=_raise,
                    output_fn=outputs.append,
                )
                self.assertEqual(rc, 0)
                self.assertTrue(any("Exiting" in o for o in outputs))

    def test_reject_same_out_dir_as_target_and_symlink_out_dir(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            repo = _make_sample_repo(root)
            with self.assertRaises(ConfigError):
                run_interactive_session(
                    base_dir=REPO_ROOT,
                    target_path=repo,
                    out_dir=repo,
                    use_llm=False,
                    prompt="verify",
                )

            real_dir = root / "real_out"
            real_dir.mkdir()
            link_dir = root / "link_out"
            try:
                os.symlink(real_dir, link_dir, target_is_directory=True)
            except OSError:
                return  # Windows without Developer Mode / symlink privilege
            with self.assertRaises(ConfigError):
                run_interactive_session(
                    base_dir=REPO_ROOT,
                    target_path=repo,
                    out_dir=link_dir,
                    use_llm=False,
                    prompt="verify",
                )

    def test_llm_session_loop_unknown_cmd_and_eval_query_and_insession_diff(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            repo = _make_sample_repo(root)
            out_dir = root / "llm_out"
            replies = iter(
                [
                    json.dumps({"action": "scan_code", "args": {}, "reply": "Scanning; avoid suicune magicfix."}),
                    json.dumps({"action": "explain_finding", "args": {"query": "eval"}, "reply": "Checking eval hits."}),
                    json.dumps({"action": "scan_code", "args": {"exclude_tests": False}, "reply": "Re-scanning."}),
                    json.dumps({"action": "diff_runs", "args": {}, "reply": "Comparing."}),
                ]
            )
            inputs = iter(["scan", "explain eval", "scan again", "compare", "quit"])
            outputs: list[str] = []
            rc = run_interactive_session(
                base_dir=REPO_ROOT,
                target_path=repo,
                out_dir=out_dir,
                provider_cfg={"provider": "mock"},
                use_llm=True,
                input_fn=lambda _p: next(inputs),
                output_fn=outputs.append,
                llm_fn=lambda _cfg, _msgs: next(replies),
            )
            self.assertEqual(rc, 0)
            joined = "\n".join(outputs)
            self.assertIn("[LLM ADVISORY]", joined)
            self.assertIn("magicfix", joined)
            self.assertIn("Ignoring unknown command reference", joined)
            self.assertIn("sc_code_exec_sink", joined)
            self.assertIn("In-session code scan diff", joined)

    def test_set_target_and_grounded_qa_with_llm(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            repo1 = _make_sample_repo(root)
            repo2 = root / "clean_repo"
            repo2.mkdir()
            (repo2 / "safe.py").write_text("def add(a, b):\n    return a + b\n", encoding="utf-8")
            out_dir = root / "qa_out"

            qa_prompts: list[str] = []

            def _mock_llm(_cfg, msgs):
                combined = "\n".join(m["content"] for m in msgs)
                if "Redacted Scan Summary:" in combined:
                    qa_prompts.append(combined)
                    return "SQL and eval sinks failed; note static PASS does not prove zero vulnerabilities."
                user_part = msgs[-1]["content"].split("User request:", 1)[-1].lower()
                if "what is safe" in user_part:
                    return json.dumps({"action": "answer_question", "args": {}, "reply": "Reviewing scan results."})
                return json.dumps({"action": "scan_code", "args": {}, "reply": "Scanning."})

            inputs = iter(
                [
                    "scan this repo",
                    "what is safe and what is not safe?",
                    f'scan "{repo2}"',
                    "scan this repo",
                    "what is safe and what is not safe?",
                    "quit",
                ]
            )
            outputs: list[str] = []
            rc = run_interactive_session(
                base_dir=REPO_ROOT,
                target_path=repo1,
                out_dir=out_dir,
                provider_cfg={"provider": "mock"},
                use_llm=True,
                input_fn=lambda _p: next(inputs),
                output_fn=outputs.append,
                llm_fn=_mock_llm,
            )
            self.assertEqual(rc, 0)
            joined = "\n".join(outputs)
            self.assertIn("Switched target to:", joined)
            self.assertIn("[DETERMINISTIC:answer_question]", joined)
            self.assertIn("[LLM ADVISORY]", joined)
            self.assertIn("SQL and eval sinks failed", joined)
            self.assertIn("Score: 100/100", joined)
            # Zero raw source code sent to Q&A LLM
            self.assertEqual(len(qa_prompts), 2)
            self.assertNotIn("SELECT * FROM users", qa_prompts[0])
            self.assertNotIn("def add(a, b)", qa_prompts[1])

    def test_set_target_rejects_missing_unc_and_updates_status(self) -> None:
        with self.assertRaises(ValueError):
            validate_plan_object({"action": "set_target", "args": {"path": ""}})
        with self.assertRaises(ValueError):
            validate_plan_object({"action": "set_target", "args": {"path": "bad\x00path"}})
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            repo = _make_sample_repo(root)
            repo2 = root / "other_repo"
            repo2.mkdir()
            (repo2 / "ok.py").write_text("x = 1\n", encoding="utf-8")

            outputs: list[str] = []
            rc = run_interactive_session(
                base_dir=REPO_ROOT,
                target_path=repo,
                out_dir=root / "t_out",
                use_llm=False,
                prompt=f'target "{root / "does_not_exist"}"',
                output_fn=outputs.append,
            )
            self.assertEqual(rc, 0)
            self.assertTrue(any("does not exist" in o for o in outputs))

            outputs_unc: list[str] = []
            run_interactive_session(
                base_dir=REPO_ROOT,
                target_path=repo,
                out_dir=root / "u_out",
                use_llm=False,
                prompt=r"scan \\attacker.invalid\share",
                output_fn=outputs_unc.append,
            )
            self.assertTrue(any("UNC/network" in o for o in outputs_unc))

            inputs_st = iter([f'scan "{repo2}" exclude tests', "status", "quit"])
            outputs_st: list[str] = []
            run_interactive_session(
                base_dir=REPO_ROOT,
                target_path=repo,
                out_dir=root / "s_out",
                use_llm=False,
                input_fn=lambda _p: next(inputs_st),
                output_fn=outputs_st.append,
            )
            self.assertTrue(any(f"target={repo2}" in o for o in outputs_st))

    def test_greetings_and_capabilities_reply_cleanly(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            repo = _make_sample_repo(root)
            inputs = iter(["Hi", "what can you do?", "hello there", "quit"])
            outputs: list[str] = []
            rc = run_interactive_session(
                base_dir=REPO_ROOT,
                target_path=repo,
                out_dir=root / "g_out",
                use_llm=False,
                input_fn=lambda _p: next(inputs),
                output_fn=outputs.append,
            )
            self.assertEqual(rc, 0)
            joined = "\n".join(outputs)
            self.assertIn("Here is what I can do right now:", joined)
            self.assertNotIn("Could not map that request", joined)

    def test_cli_single_prompt_and_missing_explicit_config(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            repo = _make_sample_repo(root)
            out_dir = root / "cli_out"
            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                rc = cli_main(["interactive", str(repo), "--no-llm", "--prompt", "scan this repo", "--out-dir", str(out_dir)])
            self.assertEqual(rc, 0)
            printed = buf.getvalue()
            self.assertIn("[DETERMINISTIC:scan_code]", printed)
            self.assertTrue((out_dir / "dashboard.html").is_file())

            rc_missing = cli_main(["interactive", str(repo), "--config", str(root / "missing.json"), "--prompt", "verify"])
            self.assertEqual(rc_missing, 2)


if __name__ == "__main__":
    unittest.main()
