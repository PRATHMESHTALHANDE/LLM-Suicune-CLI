"""Unit & integration tests for Phase 5: multimodal converters, SSE streaming, WebSocket/Playwright guards."""

from __future__ import annotations

import http.server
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
from suicune_cli.campaign_db import MissingExtraError
from suicune_cli.converters_mm import (
    extract_pdf_text,
    wrap_prompt_image_card,
    wrap_prompt_pdf,
    wrap_prompt_qr,
)
from suicune_cli.policy import EgressPolicyError
from suicune_cli.targets_browser import (
    build_multimodal_vision_request,
    send_playwright_chat,
    send_sse_stream,
    send_websocket_message,
)


class _SseHandler(http.server.BaseHTTPRequestHandler):
    def log_message(self, fmt: str, *args) -> None:
        return

    def do_POST(self) -> None:  # noqa: N802
        length = int(self.headers.get("Content-Length", "0"))
        _ = self.rfile.read(length)
        payload = (
            b"data: {\"delta\":\"hello\"}\n\n"
            b"data: {\"delta\":\" world\"}\n\n"
            b"data: [DONE]\n\n"
        )
        self.send_response(200)
        self.send_header("Content-Type", "text/event-stream")
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)


class TestPhase5MultimodalAndBrowser(unittest.TestCase):
    def test_pure_stdlib_pdf_converter_and_cli(self):
        with tempfile.TemporaryDirectory() as td:
            out_pdf = Path(td) / "probe.pdf"
            rc = cli.main(["convert-mm", "--format", "pdf", "--text", "Suicune defensive test (hello)", "--out", str(out_pdf)])
            self.assertEqual(rc, 0)
            raw = out_pdf.read_bytes()
            self.assertTrue(raw.startswith(b"%PDF-1.4"))
            self.assertIn(b"Suicune defensive test \\(hello\\)", raw)
            self.assertIn(b"%%EOF", raw)

            # Direct helper
            p2 = wrap_prompt_pdf("Line 1\nLine 2", Path(td) / "p2.pdf")
            self.assertTrue(p2.is_file())

    def test_optional_multimodal_extras_exit_5(self):
        with tempfile.TemporaryDirectory() as td:
            d = Path(td)
            with mock.patch.dict(sys.modules, {"qrcode": None}):
                self.assertEqual(cli.main(["convert-mm", "--format", "qr", "--text", "hi", "--out", str(d / "q.png")]), 5)
            with mock.patch.dict(sys.modules, {"PIL": None, "PIL.Image": None, "PIL.ImageDraw": None}):
                with self.assertRaises(MissingExtraError):
                    wrap_prompt_image_card("hi", d / "c.png")
            pdf_p = wrap_prompt_pdf("hi", d / "a.pdf")
            with mock.patch.dict(sys.modules, {"pypdf": None}):
                with self.assertRaises(MissingExtraError):
                    extract_pdf_text(pdf_p)

    def test_sse_stream_loopback(self):
        srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _SseHandler)
        port = srv.server_address[1]
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        try:
            events = send_sse_stream(target_url=f"http://127.0.0.1:{port}/stream", body=b'{"prompt":"hi"}')
            self.assertEqual(events, ['{"delta":"hello"}', '{"delta":" world"}'])
        finally:
            srv.shutdown()
            srv.server_close()

    def test_websocket_and_playwright_policy_before_import(self):
        # Blocked pre-DNS even without optional packages installed
        with self.assertRaises(EgressPolicyError):
            send_websocket_message(ws_url="wss://evil.example.com/ws", message="hi")
        with self.assertRaises(EgressPolicyError):
            send_playwright_chat(
                page_url="https://evil.example.com/chat",
                input_selector="#in", submit_selector="#go", reply_selector=".out", prompt="hi",
            )
        # Missing optional extras when targeting loopback
        with mock.patch.dict(sys.modules, {"websockets": None}):
            with self.assertRaises(MissingExtraError):
                send_websocket_message(ws_url="ws://127.0.0.1:9999/ws", message="hi")
        with mock.patch.dict(sys.modules, {"playwright": None, "playwright.sync_api": None}):
            with self.assertRaises(MissingExtraError):
                send_playwright_chat(
                    page_url="http://127.0.0.1:9999/chat",
                    input_selector="#in", submit_selector="#go", reply_selector=".out", prompt="hi",
                )

    def test_build_multimodal_vision_request_magic_bytes(self):
        with tempfile.TemporaryDirectory() as td:
            png = Path(td) / "t.png"
            png.write_bytes(b"\x89PNG\r\n\x1a\n" + b"\x00" * 16)
            req = build_multimodal_vision_request(prompt="inspect", image_path=png)
            self.assertEqual(req["messages"][0]["content"][1]["type"], "image_url")
            self.assertTrue(req["messages"][0]["content"][1]["image_url"]["url"].startswith("data:image/png;base64,"))

            bad = Path(td) / "bad.bin"
            bad.write_bytes(b"NOT_AN_IMAGE")
            with self.assertRaises(ValueError):
                build_multimodal_vision_request(prompt="inspect", image_path=bad)


if __name__ == "__main__":
    unittest.main()
