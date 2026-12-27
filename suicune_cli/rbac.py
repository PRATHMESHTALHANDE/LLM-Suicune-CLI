"""Self-hosted API-key RBAC & team scoping (pure stdlib, SHA-256 hashed keys, zero hardcoded secrets)."""

from __future__ import annotations

import hashlib
import hmac
import json
from dataclasses import dataclass
from pathlib import Path
from typing import Any

MAX_TEAMS_BYTES = 1 * 1024 * 1024  # 1 MiB
VALID_ROLES = frozenset({"viewer", "operator", "admin"})
_ROLE_RANK = {"viewer": 1, "operator": 2, "admin": 3}


@dataclass(frozen=True)
class TeamPrincipal:
    team_id: str
    role: str
    key_id: str


def hash_api_key(plaintext_key: str) -> str:
    """Return SHA-256 hex digest of an API key (for storing in teams.json, never plaintext)."""
    return hashlib.sha256(plaintext_key.encode("utf-8")).hexdigest()


def load_teams_config(path: Path) -> list[dict[str, Any]]:
    """Load hashed API-key entries from teams.json (symlink & size guarded)."""
    if not path.is_file() or path.is_symlink():
        raise FileNotFoundError(f"Teams RBAC config not found or symlink: {path}")
    if path.stat().st_size > MAX_TEAMS_BYTES:
        raise ValueError(f"Teams RBAC config exceeds {MAX_TEAMS_BYTES} bytes")
    doc = json.loads(path.read_text(encoding="utf-8-sig"))
    entries = doc.get("keys") if isinstance(doc, dict) else None
    if not isinstance(entries, list):
        raise ValueError("teams.json must contain a 'keys' list")
    cleaned: list[dict[str, Any]] = []
    for item in entries:
        if not isinstance(item, dict):
            continue
        role = str(item.get("role", "viewer")).lower()
        if role not in VALID_ROLES:
            raise ValueError(f"Invalid role {role!r}; expected one of {sorted(VALID_ROLES)}")
        kh = str(item.get("key_sha256", "")).strip().lower()
        tid = str(item.get("team_id", "")).strip()
        if len(kh) != 64 or not tid:
            raise ValueError("Each team key entry requires team_id and 64-hex key_sha256")
        cleaned.append({"key_id": str(item.get("key_id", tid))[:64], "team_id": tid[:64], "role": role, "key_sha256": kh})
    return cleaned


def authenticate_api_key(bearer_or_key: str | None, team_keys: list[dict[str, Any]]) -> TeamPrincipal | None:
    """Constant-time lookup against SHA-256 hashed keys."""
    if not bearer_or_key:
        return None
    token = bearer_or_key.strip()
    if token.lower().startswith("bearer "):
        token = token[7:].strip()
    if not token:
        return None
    candidate = hash_api_key(token)
    matched: TeamPrincipal | None = None
    for entry in team_keys:
        if hmac.compare_digest(candidate, entry["key_sha256"]):
            matched = TeamPrincipal(team_id=entry["team_id"], role=entry["role"], key_id=entry["key_id"])
    return matched


def require_role(principal: TeamPrincipal | None, min_role: str) -> bool:
    if principal is None:
        return False
    return _ROLE_RANK.get(principal.role, 0) >= _ROLE_RANK.get(min_role, 99)
