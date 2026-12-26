"""In-process session-isolated PII anonymization Vault (LLM Guard-style).

Supports email, SSN, Luhn-validated credit cards, phone numbers, IBANs, and IPv4 addresses.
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
_EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
_SSN_RE = re.compile(r"\b\d{3}-\d{2}-\d{4}\b")
_CC_RE = re.compile(r"\b(?:\d{4}[-\s]?){3}\d{4}\b")
_PHONE_RE = re.compile(r"(?<!\w)(?:\+\d{1,3}[\s.-]?)?(?:\(\d{3}\)|\d{3})[\s.-]\d{3}[\s.-]\d{4}(?!\w)")
_IBAN_RE = re.compile(r"\b[A-Z]{2}\d{2}[A-Z0-9]{11,30}\b")
_IPV4_RE = re.compile(r"\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b")


def is_luhn_valid(candidate: str) -> bool:
    """Validate credit-card digit sequence with the Luhn checksum."""
    digits = [int(ch) for ch in candidate if ch.isdigit()]
    if len(digits) < 13 or len(digits) > 19:
        return False
    total = 0
    for idx, d in enumerate(reversed(digits)):
        if idx % 2 == 1:
            d *= 2
            if d > 9:
                d -= 9
        total += d
    return total % 10 == 0


def detect_pii_types(text: str) -> list[str]:
    """Return list of PII categories detected in text without returning raw PII."""
    found: list[str] = []
    if _EMAIL_RE.search(text):
        found.append("email")
    if _SSN_RE.search(text):
        found.append("ssn")
    if any(is_luhn_valid(m.group(0)) for m in _CC_RE.finditer(text)):
        found.append("credit_card")
    if _PHONE_RE.search(text):
        found.append("phone")
    if _IBAN_RE.search(text):
        found.append("iban")
    if _IPV4_RE.search(text):
        found.append("ipv4")
    return found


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

    def _replace_match(self, raw: str) -> str:
        if raw in self._rev:
            return self._rev[raw]
        if len(self._map) >= self.max_entries:
            return "<SUICUNE_PII_OVERFLOW>"
        tok = f"<SUICUNE_PII_{secrets.token_hex(8)}>"
        self._map[tok] = raw
        self._rev[raw] = tok
        return tok

    def anonymize(self, text: str) -> tuple[str, int]:
        if self.is_expired():
            self.clear()
        replaced = 0
        out = text

        def _apply(pat: re.Pattern[str], *, luhn_only: bool = False) -> None:
            nonlocal out, replaced

            def _sub(m: re.Match[str]) -> str:
                nonlocal replaced
                raw = m.group(0)
                if luhn_only and not is_luhn_valid(raw):
                    return raw
                replaced += 1
                return self._replace_match(raw)

            out = pat.sub(_sub, out)

        _apply(_EMAIL_RE)
        _apply(_SSN_RE)
        _apply(_CC_RE, luhn_only=True)
        _apply(_PHONE_RE)
        _apply(_IBAN_RE)
        _apply(_IPV4_RE)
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
