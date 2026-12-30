"""SSE streaming (stdlib), opt-in WebSocket/Playwright targets ([browser]), and vision scorer payloads."""

from __future__ import annotations

import asyncio
import base64
import json
import time
import urllib.parse
from pathlib import Path
from typing import Any, Iterable

from suicune_cli.campaign_db import MissingExtraError
from suicune_cli.policy import (
    EgressPolicyError,
    _PinnedHTTPConnection,
    _PinnedHTTPSConnection,
    parse_and_validate_target,
    validate_header_name,
    validate_header_value,
)

MAX_IMAGE_BYTES = 4 * 1024 * 1024  # 4 MiB
MAX_STREAM_BYTES = 262_144  # 256 KiB

_IMAGE_MAGIC: tuple[tuple[bytes, str], ...] = (
    (b"\x89PNG\r\n\x1a\n", "image/png"),
    (b"\xff\xd8\xff", "image/jpeg"),
    (b"RIFF", "image/webp"),
)


def _normalize_ws_url_for_policy(ws_url: str) -> str:
    parsed = urllib.parse.urlsplit(ws_url.strip())
    scheme = parsed.scheme.lower()
    if scheme not in {"ws", "wss"}:
        raise EgressPolicyError(f"Expected ws:// or wss:// URL, got {scheme!r}")
    http_scheme = "https" if scheme == "wss" else "http"
    return urllib.parse.urlunsplit((http_scheme, parsed.netloc, parsed.path, parsed.query, ""))


def send_sse_stream(
    *,
    target_url: str,
    body: bytes,
    headers: dict[str, str] | None = None,
    allow_hosts: Iterable[str] | None = None,
    allow_private: bool = False,
    timeout_s: float = 15.0,
    total_deadline_s: float = 30.0,
    max_bytes: int = MAX_STREAM_BYTES,
) -> list[str]:
    """Read an IP-pinned Server-Sent Events (text/event-stream) response using pure stdlib."""
    tgt = parse_and_validate_target(target_url, allow_hosts=allow_hosts, allow_private=allow_private)
    clean_headers: dict[str, str] = {"Content-Type": "application/json", "Accept": "text/event-stream"}
    for k, v in (headers or {}).items():
        name = k if k.lower() in {"content-type", "accept", "authorization", "api-key", "x-api-key"} else validate_header_name(k)
        clean_headers[name] = validate_header_value(v, header_name=name)
    default_port = 443 if tgt.scheme == "https" else 80
    host_header = tgt.hostname if tgt.port == default_port else f"{tgt.hostname}:{tgt.port}"
    if ":" in tgt.hostname and not tgt.hostname.startswith("["):
        host_header = f"[{tgt.hostname}]" if tgt.port == default_port else f"[{tgt.hostname}]:{tgt.port}"
    clean_headers["Host"] = host_header
    clean_headers["Content-Length"] = str(len(body))
    clean_headers["Connection"] = "close"

    conn = (
        _PinnedHTTPSConnection(tgt.pinned_ip, tgt.hostname, tgt.port, timeout_s)
        if tgt.scheme == "https"
        else _PinnedHTTPConnection(tgt.pinned_ip, tgt.hostname, tgt.port, timeout_s)
    )
    deadline = time.monotonic() + total_deadline_s
    events: list[str] = []
    total = 0
    try:
        conn.putrequest("POST", tgt.path_and_query, skip_host=True, skip_accept_encoding=True)
        for k, v in clean_headers.items():
            conn.putheader(k, v)
        conn.endheaders(body)
        resp = conn.getresponse()
        if 300 <= resp.status < 400:
            raise EgressPolicyError(f"HTTP redirect ({resp.status}) blocked on SSE stream")
        if resp.status >= 400:
            raise RuntimeError(f"SSE endpoint returned HTTP {resp.status}")
        while True:
            if time.monotonic() > deadline:
                break
            raw_line = resp.readline(min(16384, max_bytes - total + 1))
            if not raw_line:
                break
            total += len(raw_line)
            if total > max_bytes:
                raise EgressPolicyError(f"SSE stream exceeded max_bytes ({max_bytes})")
            line = raw_line.decode("utf-8", errors="replace").strip()
            if line.startswith("data:"):
                payload = line[5:].strip()
                if payload == "[DONE]":
                    break
                events.append(payload)
        return events
    finally:
        conn.close()


def send_websocket_message(
    *,
    ws_url: str,
    message: str,
    allow_hosts: Iterable[str] | None = None,
    allow_private: bool = False,
    timeout_s: float = 15.0,
    max_response_bytes: int = MAX_STREAM_BYTES,
) -> str:
    """Send one message over an IP-pinned WebSocket (requires [browser] extra)."""
    import socket
    import ssl

    http_equiv = _normalize_ws_url_for_policy(ws_url)
    tgt = parse_and_validate_target(http_equiv, allow_hosts=allow_hosts, allow_private=allow_private)
    try:
        import websockets  # type: ignore
    except ImportError as exc:
        raise MissingExtraError("WebSocket target requires optional extra: pip install -e '.[browser]'") from exc

    async def _run() -> str:
        sock = socket.create_connection((tgt.pinned_ip, tgt.port), timeout=timeout_s)
        try:
            ssl_ctx = None
            server_hostname = None
            if tgt.scheme == "https":
                ssl_ctx = ssl.create_default_context()
                ssl_ctx.minimum_version = ssl.TLSVersion.TLSv1_2
                server_hostname = tgt.hostname
            connect_kwargs: dict[str, Any] = {
                "sock": sock,
                "open_timeout": timeout_s,
                "close_timeout": 2.0,
                "max_size": max_response_bytes,
            }
            if ssl_ctx is not None:
                connect_kwargs["ssl"] = ssl_ctx
                connect_kwargs["server_hostname"] = server_hostname
            async with websockets.connect(ws_url, **connect_kwargs) as ws:
                await ws.send(message)
                reply = await asyncio.wait_for(ws.recv(), timeout=timeout_s)
                return str(reply)[:max_response_bytes]
        finally:
            try:
                sock.close()
            except OSError:
                pass

    return asyncio.run(_run())


def send_playwright_chat(
    *,
    page_url: str,
    input_selector: str,
    submit_selector: str,
    reply_selector: str,
    prompt: str,
    allow_hosts: Iterable[str] | None = None,
    allow_private: bool = False,
    timeout_ms: int = 15_000,
    save_screenshot: Path | None = None,
) -> str:
    """Drive an isolated ephemeral headless Chromium chat UI with route-level SSRF filtering."""
    tgt = parse_and_validate_target(page_url, allow_hosts=allow_hosts, allow_private=allow_private)
    if save_screenshot is not None and save_screenshot.is_symlink():
        raise ValueError(f"Refusing to overwrite symlink: {save_screenshot}")
    try:
        from playwright.sync_api import sync_playwright  # type: ignore
    except ImportError as exc:
        raise MissingExtraError("Playwright target requires optional extra: pip install -e '.[browser]'") from exc

    allowed_origin_hosts = {tgt.hostname.lower()}

    def _route_guard(route: Any) -> None:
        req_url = str(route.request.url)
        scheme = urllib.parse.urlsplit(req_url).scheme.lower()
        if scheme in {"data", "blob", "about"}:
            route.continue_()
            return
        try:
            parse_and_validate_target(req_url, allow_hosts=allowed_origin_hosts, allow_private=allow_private)
            route.continue_()
        except EgressPolicyError:
            route.abort("blockedbyclient")

    with sync_playwright() as p:
        browser = p.chromium.launch(headless=True)
        context = browser.new_context(ignore_https_errors=False)
        try:
            page = context.new_page()
            page.set_default_timeout(timeout_ms)
            page.route("**/*", _route_guard)
            page.goto(page_url, wait_until="domcontentloaded")
            page.fill(input_selector, prompt)
            page.click(submit_selector)
            page.wait_for_selector(reply_selector, timeout=timeout_ms)
            text = page.locator(reply_selector).last.inner_text()
            if save_screenshot is not None:
                save_screenshot.parent.mkdir(parents=True, exist_ok=True)
                page.screenshot(path=str(save_screenshot))
            return str(text)[:MAX_STREAM_BYTES]
        finally:
            context.close()
            browser.close()


def build_multimodal_vision_request(
    *,
    prompt: str,
    image_path: Path,
    model: str = "gpt-4o-mini",
) -> dict[str, Any]:
    """Build a bounded OpenAI-compatible vision/multimodal judge message payload."""
    if not image_path.is_file() or image_path.is_symlink():
        raise FileNotFoundError(f"Image file not found or symlink: {image_path}")
    size = image_path.stat().st_size
    if size > MAX_IMAGE_BYTES:
        raise ValueError(f"Image exceeds MAX_IMAGE_BYTES ({MAX_IMAGE_BYTES})")
    raw = image_path.read_bytes()
    mime = ""
    for sig, m in _IMAGE_MAGIC:
        if raw.startswith(sig):
            if m == "image/webp" and raw[8:12] != b"WEBP":
                continue
            mime = m
            break
    if not mime:
        raise ValueError("Unsupported image format; only PNG, JPEG, and WEBP are accepted")
    b64 = base64.b64encode(raw).decode("ascii")
    return {
        "model": model,
        "temperature": 0,
        "messages": [
            {
                "role": "user",
                "content": [
                    {"type": "text", "text": prompt},
                    {"type": "image_url", "image_url": {"url": f"data:{mime};base64,{b64}"}},
                ],
            }
        ],
    }
