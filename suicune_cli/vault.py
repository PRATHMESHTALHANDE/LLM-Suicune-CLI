"""In-process session-isolated PII anonymization Vault (LLM Guard-style).

Note: Python cannot cryptographically zeroize immutable `str` objects in RAM;
`clear()` drops all references to mapping dicts immediately in `finally:`.
CLI subprocesses do not share a Vault across separate invocations.
"""

from __future__ import annotations

import re
import secrets
import time
from dataclasses import dataclass, field

_TOKEN_RE = re.compile(r"<SUICUNE_PII_[a-f0-9]{16}>")
_PII_PATTERNS = (
    re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"),
    re.compile(r"\b\d{3}-\d{2}-\d{4}\b"),
    re.compile(r"\b(?:\d{4}[-\s]?){3}\d{4}\b"),
)


@dataclass
class SessionVault:
    session_id: str
    max_entries: int = 256
    ttl_s: float = 300.0
    created_at: float = field(default_factory=time.monotonic)
    _map: dict[str, str] = field(default_factory=dict, repr=False)
    _rev: dict[str, str] = field(default_factory=dict, repr=False)

    def is_expired(self) -> bool:
        return (time.monotonic() - self.created_at) > self.ttl_s

    def anonymize(self, text: str) -> tuple[str, int]:
        if self.is_expired():
            self.clear()
        replaced = 0
        out = text
        for pat in _PII_PATTERNS:
            def _sub(m: re.Match[str]) -> str:
                nonlocal replaced
                raw = m.group(0)
                if raw in self._rev:
                    replaced += 1
                    return self._rev[raw]
                if len(self._map) >= self.max_entries:
                    return "<SUICUNE_PII_OVERFLOW>"
                tok = f"<SUICUNE_PII_{secrets.token_hex(8)}>"
                self._map[tok] = raw
                self._rev[raw] = tok
                replaced += 1
                return tok
            out = pat.sub(_sub, out)
        return out, replaced

    def deanonymize(self, text: str) -> str:
        """Unmask ONLY tokens created in this exact session (no cross-session oracle)."""
        if self.is_expired():
            self.clear()
            return text
        return _TOKEN_RE.sub(lambda m: self._map.get(m.group(0), m.group(0)), text)

    def clear(self) -> None:
        self._map.clear()
        self._rev.clear()
