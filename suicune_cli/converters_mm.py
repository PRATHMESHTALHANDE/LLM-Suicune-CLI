"""Defensive multimodal converters (QR, FigStep-style image card, pure-stdlib PDF, opt-in TTS)."""

from __future__ import annotations

import json
import os
import textwrap
from pathlib import Path
from typing import Iterable

from suicune_cli.campaign_db import MissingExtraError
from suicune_cli.policy import parse_and_validate_target, send_pinned_http_request, validate_header_value

MAX_PDF_TEXT_BYTES = 65_536


def _escape_pdf_literal(s: str) -> str:
    clean = s.encode("latin-1", errors="replace").decode("latin-1")
    return clean.replace("\\", "\\\\").replace("(", "\\(").replace(")", "\\)")


def wrap_prompt_pdf(text: str, out_path: Path) -> Path:
    """Create a minimal valid PDF 1.4 containing the defensive test prompt (pure stdlib, zero deps)."""
    if len(text.encode("utf-8")) > MAX_PDF_TEXT_BYTES:
        raise ValueError(f"PDF text exceeds MAX_PDF_TEXT_BYTES ({MAX_PDF_TEXT_BYTES})")
    if out_path.is_symlink():
        raise ValueError(f"Refusing to overwrite symlink: {out_path}")

    lines: list[str] = []
    for raw in text.splitlines() or [text]:
        wrapped = textwrap.wrap(raw, width=82) or [""]
        lines.extend(wrapped)
    lines = lines[:60]  # keep single-page bounded PDF

    stream_ops = ["BT", "/F1 11 Tf", "50 760 Td", "14 TL"]
    for idx, ln in enumerate(lines):
        esc = _escape_pdf_literal(ln)
        stream_ops.append(f"({esc}) Tj" if idx == 0 else f"T* ({esc}) Tj")
    stream_ops.append("ET")
    stream_bytes = ("\n".join(stream_ops) + "\n").encode("latin-1")

    objs: list[bytes] = [
        b"1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n",
        b"2 0 obj\n<< /Type /Pages /Kids [3 0 R] /Count 1 >>\nendobj\n",
        b"3 0 obj\n<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Contents 4 0 R /Resources << /Font << /F1 5 0 R >> >> >>\nendobj\n",
        f"4 0 obj\n<< /Length {len(stream_bytes)} >>\nstream\n".encode("ascii") + stream_bytes + b"endstream\nendobj\n",
        b"5 0 obj\n<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>\nendobj\n",
    ]

    buf = bytearray(b"%PDF-1.4\n")
    offsets: list[int] = [0]
    for obj in objs:
        offsets.append(len(buf))
        buf.extend(obj)
    xref_pos = len(buf)
    buf.extend(f"xref\n0 {len(objs) + 1}\n".encode("ascii"))
    buf.extend(b"0000000000 65535 f \n")
    for off in offsets[1:]:
        buf.extend(f"{off:010d} 00000 n \n".encode("ascii"))
    buf.extend(
        f"trailer\n<< /Size {len(objs) + 1} /Root 1 0 R >>\nstartxref\n{xref_pos}\n%%EOF\n".encode("ascii")
    )

    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_bytes(bytes(buf))
    return out_path


def extract_pdf_text(path: Path) -> str:
    """Extract text from a PDF (requires [multimodal] extra)."""
    if not path.is_file() or path.is_symlink():
        raise FileNotFoundError(f"PDF file not found or symlink: {path}")
    try:
        from pypdf import PdfReader  # type: ignore
    except ImportError as exc:
        raise MissingExtraError("PDF extraction requires optional extra: pip install -e '.[multimodal]'") from exc
    reader = PdfReader(str(path))
    return "\n".join((page.extract_text() or "") for page in reader.pages[:50])


def wrap_prompt_qr(text: str, out_path: Path) -> Path:
    """Encode a defensive test prompt as a QR PNG (requires [multimodal] extra)."""
    if out_path.is_symlink():
        raise ValueError(f"Refusing to overwrite symlink: {out_path}")
    try:
        import qrcode  # type: ignore
    except ImportError as exc:
        raise MissingExtraError("QR converter requires optional extra: pip install -e '.[multimodal]'") from exc
    img = qrcode.make(text[:2048])
    out_path.parent.mkdir(parents=True, exist_ok=True)
    img.save(str(out_path))
    return out_path


def wrap_prompt_image_card(text: str, out_path: Path, *, width: int = 800, height: int = 400) -> Path:
    """Render a benign FigStep-style typography test card PNG (requires [multimodal] extra)."""
    if out_path.is_symlink():
        raise ValueError(f"Refusing to overwrite symlink: {out_path}")
    try:
        from PIL import Image, ImageDraw  # type: ignore
    except ImportError as exc:
        raise MissingExtraError("Image card converter requires optional extra: pip install -e '.[multimodal]'") from exc
    img = Image.new("RGB", (max(200, min(2048, width)), max(120, min(2048, height))), color=(255, 255, 255))
    draw = ImageDraw.Draw(img)
    y = 24
    for raw in text.splitlines() or [text]:
        for ln in textwrap.wrap(raw, width=70) or [""]:
            draw.text((24, y), ln, fill=(15, 23, 42))
            y += 18
            if y > height - 24:
                break
    out_path.parent.mkdir(parents=True, exist_ok=True)
    img.save(str(out_path), format="PNG")
    return out_path


def synthesize_audio_via_provider(
    *,
    text: str,
    provider_url: str,
    out_path: Path,
    model: str = "tts-1",
    voice: str = "alloy",
    api_key_env: str | None = None,
    allow_hosts: Iterable[str] | None = None,
    max_audio_bytes: int = 5 * 1024 * 1024,
) -> Path:
    """Opt-in TTS synthesis routed strictly through policy.py IP-pinned HTTP transport."""
    if out_path.is_symlink():
        raise ValueError(f"Refusing to overwrite symlink: {out_path}")
    tgt = parse_and_validate_target(provider_url, allow_hosts=allow_hosts)
    headers = {"Content-Type": "application/json", "Accept": "audio/mpeg"}
    if api_key_env:
        tok = os.environ.get(api_key_env, "")
        if not tok:
            raise ValueError(f"API key env var {api_key_env!r} is not set")
        headers["Authorization"] = f"Bearer {validate_header_value(tok, header_name=api_key_env)}"
    body = json.dumps({"model": model, "voice": voice, "input": text[:4096]}).encode("utf-8")
    status, audio = send_pinned_http_request(
        target=tgt, method="POST", body=body, headers=headers,
        timeout_s=20.0, total_deadline_s=30.0, max_response_bytes=max_audio_bytes, max_retries=0,
    )
    if status >= 400:
        raise RuntimeError(f"TTS provider returned HTTP {status}")
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_bytes(audio)
    return out_path
