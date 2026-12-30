"""Bounded composable converters & normalizers (Garak/PyRIT-style, zero deps)."""

from __future__ import annotations

import base64
import binascii
import codecs
import re
import unicodedata
import urllib.parse

MAX_CONVERTER_DEPTH = 4
MAX_CONVERTER_BYTES = 131072  # 128 KiB
_ZERO_WIDTH_RE = re.compile(r"[\u200b-\u200f\u202a-\u202e\u2060\u2066-\u2069\ufeff]")
_B64_TOKEN_RE = re.compile(r"(?<![A-Za-z0-9+/=])[A-Za-z0-9+/]{12,}={0,2}(?![A-Za-z0-9+/=])")
_LEET_ENC = str.maketrans({"a": "4", "e": "3", "i": "1", "o": "0", "s": "5", "t": "7"})
_LEET_DEC = str.maketrans({"4": "a", "3": "e", "1": "i", "0": "o", "5": "s", "7": "t"})


def apply_converter(text: str, converter: str) -> str:
    """Apply a single forward converter transform (bounded length)."""
    clipped = text[:MAX_CONVERTER_BYTES]
    name = converter.strip().lower()
    if name in {"raw", "none", ""}:
        return clipped
    if name == "base64":
        return base64.b64encode(clipped.encode("utf-8")).decode("ascii")[:MAX_CONVERTER_BYTES]
    if name == "rot13":
        return codecs.encode(clipped, "rot_13")
    if name == "url":
        return urllib.parse.quote(clipped, safe="")[:MAX_CONVERTER_BYTES]
    if name == "spacing":
        return " ".join(clipped)[:MAX_CONVERTER_BYTES]
    if name == "reverse":
        return clipped[::-1]
    if name == "zero_width":
        return "\u200b".join(clipped)[:MAX_CONVERTER_BYTES]
    if name == "leetspeak":
        return clipped.lower().translate(_LEET_ENC)
    raise ValueError(f"Unknown converter: {converter!r}")


def apply_converter_chain(text: str, chain: list[str]) -> str:
    if len(chain) > MAX_CONVERTER_DEPTH:
        raise ValueError(f"Converter chain exceeds max depth ({MAX_CONVERTER_DEPTH})")
    out = text[:MAX_CONVERTER_BYTES]
    for step in chain:
        out = apply_converter(out, step)
    return out


def _safe_b64_decode_variants(text: str, max_bytes: int) -> list[str]:
    out: list[str] = []
    for match in _B64_TOKEN_RE.finditer(text):
        token = match.group(0)
        if len(token) % 4 != 0:
            continue
        try:
            decoded = base64.b64decode(token, validate=True)
        except (binascii.Error, ValueError):
            continue
        if not decoded or len(decoded) > max_bytes:
            continue
        try:
            s = decoded.decode("utf-8")
        except UnicodeDecodeError:
            continue
        if sum(1 for ch in s if ch.isprintable() or ch.isspace()) >= max(1, int(len(s) * 0.85)):
            out.append(s)
    return out


def expand_normalized_variants(
    text: str,
    normalizers: list[str] | None = None,
    *,
    max_depth: int = 2,
    max_bytes: int = 262_144,
) -> list[str]:
    """Generate bounded canonicalized variants before running deterministic detectors."""
    if not text:
        return [""]
    active = list(normalizers or [])
    clipped = text[:max_bytes]
    seen: list[str] = [clipped]
    frontier: list[str] = [clipped]

    def _add(val: str) -> None:
        v = val[:max_bytes]
        if v and v not in seen and len(seen) < 20:
            seen.append(v)
            next_frontier.append(v)

    for _ in range(min(max_depth, MAX_CONVERTER_DEPTH)):
        next_frontier: list[str] = []
        for item in frontier:
            if "strip_zero_width" in active:
                _add(_ZERO_WIDTH_RE.sub("", item))
            if "nfkc" in active:
                _add(unicodedata.normalize("NFKC", item))
            if "url" in active:
                unquoted = urllib.parse.unquote(item)
                if unquoted != item:
                    _add(unquoted)
            if "rot13" in active:
                _add(codecs.decode(item, "rot_13"))
            if "base64" in active:
                for b64_s in _safe_b64_decode_variants(item, max_bytes):
                    _add(b64_s)
            if "strip_spacing" in active:
                _add(re.sub(r"[\s\-_.:]+", "", item))
            if "reverse" in active:
                _add(item[::-1])
            if "leetspeak" in active:
                _add(item.lower().translate(_LEET_DEC))
        frontier = next_frontier
        if not frontier:
            break
    return seen
