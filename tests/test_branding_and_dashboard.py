"""Offline tests for CLI branding (`suicune_cli/branding.py`) and glassmorphic dashboard."""

from __future__ import annotations

import base64
import hashlib
import re
import tempfile
import unittest
from pathlib import Path

from suicune_cli.branding import detect_terminal_style, render_interactive_banner
from suicune_cli.dashboard import _CSS_HASH, _STATIC_CSS, render_dashboard_html, render_diff_html
from suicune_cli.interactive import _sanitize_terminal


class TestBrandingAndDashboard(unittest.TestCase):
    def test_detect_terminal_style_gates_and_tiers(self) -> None:
        # Non-TTY, NO_COLOR, CI, TERM=dumb, and vt_enabled=False all disable ANSI
        self.assertEqual(detect_terminal_style(is_tty=False, env={})["color_tier"], "none")
        self.assertEqual(detect_terminal_style(is_tty=True, vt_enabled=True, env={"NO_COLOR": "1"})["color_tier"], "none")
        self.assertEqual(detect_terminal_style(is_tty=True, vt_enabled=True, env={"CI": "true"})["color_tier"], "none")
        self.assertEqual(detect_terminal_style(is_tty=True, vt_enabled=True, env={"TERM": "dumb"})["color_tier"], "none")
        self.assertEqual(detect_terminal_style(is_tty=True, vt_enabled=False, env={})["color_tier"], "none")

        # 256-color default vs truecolor when COLORTERM set
        st256 = detect_terminal_style(is_tty=True, vt_enabled=True, can_unicode=True, env={}, term_width=100)
        self.assertEqual(st256["color_tier"], "ansi256")
        self.assertTrue(st256["unicode_ok"])

        st_tc = detect_terminal_style(
            is_tty=True, vt_enabled=True, can_unicode=False, env={"COLORTERM": "truecolor"}, term_width=60
        )
        self.assertEqual(st_tc["color_tier"], "truecolor")
        self.assertFalse(st_tc["unicode_ok"])
        self.assertEqual(st_tc["width"], 60)

    def test_banner_emblem_ascii_fallback_narrow_and_sanitization(self) -> None:
        self.assertIsNone(
            render_interactive_banner(target=".", mode_banner="offline", sanitizer=_sanitize_terminal, style={"color_tier": "none"})
        )

        # Default wide truecolor renders baked 42x28 wolf beside shorter SUICUNE wordmark
        wide = render_interactive_banner(
            target=r"C:\my\repo",
            mode_banner="provider=ollama model=qwen2.5-coder:3b",
            sanitizer=_sanitize_terminal,
            style={"color_tier": "truecolor", "unicode_ok": True, "width": 100, "image_proto": None},
        )
        assert wide is not None
        self.assertIn("█▀▀▀", _sanitize_terminal(wide))
        self.assertIn("48;2;", wide)  # truecolor half-block background for baked mascot
        self.assertNotIn("\x1b_G", wide)
        self.assertNotIn("1337;File=", wide)
        self.assertIn("read-only", wide)

        # Narrow unicode fallback renders wordmark only (no line wrap)
        narrow_uni = render_interactive_banner(
            target="C:/repo",
            mode_banner="offline",
            sanitizer=_sanitize_terminal,
            style={"color_tier": "ansi256", "unicode_ok": True, "width": 60, "image_proto": None},
        )
        assert narrow_uni is not None
        self.assertIn("█▀▀▀", _sanitize_terminal(narrow_uni))
        self.assertNotIn("48;5;", narrow_uni)

        # Narrow ASCII fallback renders compact ASCII SUICUNE wordmark
        narrow = render_interactive_banner(
            target="C:/repo",
            mode_banner="offline",
            sanitizer=_sanitize_terminal,
            style={"color_tier": "ansi256", "unicode_ok": False, "width": 58, "image_proto": None},
        )
        assert narrow is not None
        self.assertIn("___", _sanitize_terminal(narrow))
        self.assertIn("read-only", narrow)

        # Ultra-narrow fallback (<40 cols) renders minimal bold title
        tiny = render_interactive_banner(
            target="C:/repo",
            mode_banner="offline",
            sanitizer=_sanitize_terminal,
            style={"color_tier": "ansi256", "unicode_ok": False, "width": 30, "image_proto": None},
        )
        assert tiny is not None
        self.assertIn("SUICUNE", _sanitize_terminal(tiny))
        self.assertNotIn("___", _sanitize_terminal(tiny))

    def test_startup_animation_cursor_restore_and_opt_out(self) -> None:
        from suicune_cli.branding import play_startup_animation

        chunks: list[str] = []
        sleeps: list[float] = []
        ran = play_startup_animation(
            target=".",
            mode_banner="offline",
            sanitizer=_sanitize_terminal,
            style={"color_tier": "truecolor", "unicode_ok": True, "width": 100, "image_proto": None},
            env={},
            write_fn=chunks.append,
            sleep_fn=sleeps.append,
        )
        self.assertTrue(ran)
        joined = "".join(chunks)
        self.assertIn("\x1b[?25l", joined)
        self.assertIn("\x1b[?25h", joined)
        self.assertIn("48;2;", joined)
        self.assertGreater(len(sleeps), 0)

        # Opt-out via SUICUNE_NO_ANIM=1 skips animation
        skipped = play_startup_animation(
            target=".",
            mode_banner="offline",
            sanitizer=_sanitize_terminal,
            style={"color_tier": "truecolor", "unicode_ok": True, "width": 100, "image_proto": None},
            env={"SUICUNE_NO_ANIM": "1"},
            write_fn=chunks.append,
            sleep_fn=sleeps.append,
        )
        self.assertFalse(skipped)

        # Cursor is ALWAYS restored even if KeyboardInterrupt fires mid-animation
        int_chunks: list[str] = []

        def _interrupt(_s: float) -> None:
            raise KeyboardInterrupt()

        with self.assertRaises(KeyboardInterrupt):
            play_startup_animation(
                target=".",
                mode_banner="offline",
                sanitizer=_sanitize_terminal,
                style={"color_tier": "truecolor", "unicode_ok": True, "width": 100, "image_proto": None},
                env={},
                write_fn=int_chunks.append,
                sleep_fn=_interrupt,
            )
        self.assertIn("\x1b[?25h", "".join(int_chunks))

    def test_opt_in_kitty_and_iterm2_inline_png(self) -> None:
        self.assertEqual(
            detect_terminal_style(is_tty=True, vt_enabled=True, env={"SUICUNE_IMAGE": "kitty"})["image_proto"],
            "kitty",
        )
        self.assertEqual(
            detect_terminal_style(is_tty=True, vt_enabled=True, env={"SUICUNE_IMAGE": "iterm2"})["image_proto"],
            "iterm2",
        )
        # Blocked inside tmux/screen and unknown values ignored
        self.assertIsNone(
            detect_terminal_style(is_tty=True, vt_enabled=True, env={"SUICUNE_IMAGE": "kitty", "TMUX": "1"})["image_proto"]
        )
        self.assertIsNone(
            detect_terminal_style(is_tty=True, vt_enabled=True, env={"SUICUNE_IMAGE": "bogus"})["image_proto"]
        )

        with tempfile.TemporaryDirectory() as td:
            png = Path(td) / "m.png"
            png.write_bytes(b"\x89PNG\r\n\x1a\n" + b"\x00" * 32)
            out_k = render_interactive_banner(
                target=".",
                mode_banner="offline",
                sanitizer=_sanitize_terminal,
                style={"color_tier": "truecolor", "unicode_ok": True, "width": 80, "image_proto": "kitty"},
                mascot_png_path=png,
            )
            assert out_k is not None
            self.assertIn("\x1b_Gf=100,a=T,", out_k)
            self.assertIn("█▀▀▀", _sanitize_terminal(out_k))

            out_i = render_interactive_banner(
                target=".",
                mode_banner="offline",
                sanitizer=_sanitize_terminal,
                style={"color_tier": "truecolor", "unicode_ok": True, "width": 80, "image_proto": "iterm2"},
                mascot_png_path=png,
            )
            assert out_i is not None
            self.assertIn("\x1b]1337;File=inline=1;", out_i)

            # Missing PNG safely falls back to wordmark only
            out_miss = render_interactive_banner(
                target=".",
                mode_banner="offline",
                sanitizer=_sanitize_terminal,
                style={"color_tier": "truecolor", "unicode_ok": True, "width": 80, "image_proto": "kitty"},
                mascot_png_path=Path(td) / "nope.png",
            )
            assert out_miss is not None
            self.assertNotIn("\x1b_G", out_miss)
            self.assertIn("█▀▀▀", _sanitize_terminal(out_miss))

        # Dynamic OSC/CSI injection in target_path must be stripped
        dirty = render_interactive_banner(
            target="repo\x1b]8;;https://evil.test\x07CLICK\x1b]8;;\x07\x1b[31mRED\x1b[0m",
            mode_banner="offline",
            sanitizer=_sanitize_terminal,
            style={"color_tier": "truecolor", "unicode_ok": True, "width": 100},
        )
        assert dirty is not None
        self.assertNotIn("\x1b]8;;", dirty)
        self.assertNotIn("\x1b[31m", dirty)
        self.assertIn("CLICK", dirty)

    def test_dashboard_and_diff_glassmorphism_csp_and_theme_classes(self) -> None:
        summary = {
            "run_id": "abc123",
            "provenance": "STATIC_CODE_SCAN",
            "posture_score": 82,
            "grade": "B",
            "coverage_pct": 100.0,
            "incomplete": False,
            "counts": {"PASS": 9, "FAIL": 1, "SKIPPED": 0},
            "active_fails_by_severity": {"critical": 0, "high": 1, "medium": 0, "low": 0},
            "category_breakdown": {"OWASP-LLM01": {"PASS": 1, "FAIL": 1, "UNCERTAIN": 0, "SKIPPED": 0}},
        }
        findings = [
            {"probe_id": "app.py:1", "detector_id": "sc_prompt_concat", "severity": "high", "status": "FAIL", "evidence_hmac": "ok"}
        ]
        chains = [
            {
                "chain_id": "c1",
                "title": "Test Chain",
                "mode": "mock_sim",
                "chain_status": "ESCALATED",
                "steps": [{"step_id": "s1", "status": "FAIL"}, {"step_id": "s2", "status": "PASS"}],
                "edges": [{"from": "s1", "to": "s2"}],
            }
        ]
        history = [{"posture_score": 70}, {"posture_score": 82}]
        html_doc = render_dashboard_html(summary=summary, findings=findings, chains=chains, history=history)
        diff_doc = render_diff_html(
            {
                "baseline_run_id": "r1",
                "current_run_id": "r2",
                "score_delta": 12,
                "comparable": True,
                "has_regression": False,
                "transition_counts": {"FIXED": 1},
                "changes": [{"probe_id": "p1", "detector_id": "d1", "baseline": "FAIL", "current": "PASS", "transition": "FIXED"}],
            }
        )

        expected_hash = base64.b64encode(hashlib.sha256(_STATIC_CSS.encode("utf-8")).digest()).decode("ascii")
        self.assertEqual(_CSS_HASH, expected_hash)

        for doc in (html_doc, diff_doc):
            self.assertIn(f"style-src 'sha256-{expected_hash}'", doc)
            self.assertIn("script-src 'none'", doc)
            self.assertIn("img-src 'none'", doc)
            self.assertIn("class=\"emblem\"", doc)
            self.assertIn("backdrop-filter:blur(", doc)
            self.assertIn("prefers-color-scheme:light", doc)
            self.assertIn("prefers-reduced-transparency:reduce", doc)
            self.assertIn("@media print", doc)
            self.assertNotIn("<script", doc.lower())
            self.assertIsNone(re.search(r'\bstyle\s*=', doc, re.IGNORECASE))
            self.assertNotIn("http://", doc.lower())
            self.assertNotIn("https://", doc.lower())
            self.assertNotIn("data:", doc.lower())

        # Ensure SVG renderers use theme CSS classes (no hardcoded fill/stroke hex outside <style>)
        body_html = html_doc.split("</style>", 1)[1]
        self.assertIsNone(re.search(r'\b(?:fill|stroke)\s*=\s*"#[0-9a-fA-F]+"', body_html))
        for cls in ("svg-track", "svg-bar-track", "svg-text", "svg-muted", "svg-line", "svg-node", "svg-edge"):
            self.assertIn(cls, body_html)


if __name__ == "__main__":
    unittest.main()
