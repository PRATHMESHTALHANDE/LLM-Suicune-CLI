"""Opt-in atomic local response cache (disabled automatically on --repeat > 1 or --fail-on-drift)."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Any

from suicune_cli.report import atomic_write_text


def cache_key_for_request(
    *,
    target_mode: str,
    target_url: str | None,
    model: str | None,
    system_prompt_hash: str,
    messages: list[dict[str, str]],
) -> str:
    payload = {
        "target_mode": target_mode,
        "target_url": target_url or "",
        "model": model or "",
        "system_prompt_hash": system_prompt_hash,
        "messages": messages,
    }
    raw = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()


class LocalResponseCache:
    def __init__(self, cache_dir: Path) -> None:
        self.cache_dir = cache_dir
        self.hits = 0
        self.misses = 0

    def get(self, key: str) -> str | None:
        p = self.cache_dir / f"{key}.json"
        if not p.is_file() or p.is_symlink():
            self.misses += 1
            return None
        try:
            doc = json.loads(p.read_text(encoding="utf-8-sig"))
            val = doc.get("response_text")
            if isinstance(val, str):
                self.hits += 1
                return val
        except (OSError, json.JSONDecodeError):
            pass
        self.misses += 1
        return None

    def put(self, key: str, response_text: str) -> None:
        p = self.cache_dir / f"{key}.json"
        atomic_write_text(p, json.dumps({"response_text": response_text}, ensure_ascii=True) + "\n", mode=0o600)
