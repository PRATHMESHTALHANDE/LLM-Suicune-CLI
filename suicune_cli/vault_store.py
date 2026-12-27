"""Opt-in AES-256-GCM encrypted persistent multi-process PII Vault ([vault-encrypted] extra).

Stores zero plaintext PII at rest. Encryption key must be supplied via SUICUNE_VAULT_KEY
(base64url-encoded 32-byte key) or passed explicitly. Namespaced by (tenant_id, session_id)
with strict TTL expiry.
"""

from __future__ import annotations

import base64
import contextlib
import json
import os
import secrets
import sqlite3
import time
from pathlib import Path
from typing import Any

from suicune_cli.campaign_db import MissingExtraError

_SCHEMA = """
CREATE TABLE IF NOT EXISTS vault_entries (
    tenant_id TEXT NOT NULL,
    session_id TEXT NOT NULL,
    nonce_b64 TEXT NOT NULL,
    ciphertext_b64 TEXT NOT NULL,
    expires_at REAL NOT NULL,
    PRIMARY KEY (tenant_id, session_id)
);
"""


def _load_key_bytes(key_env: str = "SUICUNE_VAULT_KEY") -> bytes:
    raw = os.environ.get(key_env, "").strip()
    if not raw:
        raise ValueError(f"Missing encryption key env var {key_env!r} (expected base64url 32-byte key)")
    padded = raw + "=" * (-len(raw) % 4)
    key = base64.urlsafe_b64decode(padded.encode("ascii"))
    if len(key) != 32:
        raise ValueError(f"{key_env} must decode to exactly 32 bytes for AES-256-GCM")
    return key


def _require_aesgcm():
    try:
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM  # type: ignore
    except ImportError as exc:
        raise MissingExtraError("Encrypted vault requires optional extra: pip install -e '.[vault-encrypted]'") from exc
    return AESGCM


def _encrypt_dict(data: dict[str, str], key: bytes, aad: bytes, *, aesgcm_cls: Any = None) -> tuple[str, str]:
    cls = aesgcm_cls or _require_aesgcm()
    nonce = secrets.token_bytes(12)
    pt = json.dumps(data, sort_keys=True, ensure_ascii=True).encode("utf-8")
    ct = cls(key).encrypt(nonce, pt, aad)
    return base64.b64encode(nonce).decode("ascii"), base64.b64encode(ct).decode("ascii")


def _decrypt_dict(nonce_b64: str, ct_b64: str, key: bytes, aad: bytes, *, aesgcm_cls: Any = None) -> dict[str, str]:
    cls = aesgcm_cls or _require_aesgcm()
    nonce = base64.b64decode(nonce_b64.encode("ascii"))
    ct = base64.b64decode(ct_b64.encode("ascii"))
    pt = cls(key).decrypt(nonce, ct, aad)
    obj = json.loads(pt.decode("utf-8"))
    return {str(k): str(v) for k, v in obj.items()} if isinstance(obj, dict) else {}


def _aad(tenant_id: str, session_id: str) -> bytes:
    """Canonical collision-free AAD binding tenant_id and session_id."""
    return json.dumps([tenant_id, session_id], separators=(",", ":"), ensure_ascii=True).encode("utf-8")


class EncryptedSQLiteVaultStore:
    """Persistent AES-256-GCM encrypted SQLite store keyed by (tenant_id, session_id)."""

    def __init__(self, db_path: Path, *, key_bytes: bytes | None = None, key_env: str = "SUICUNE_VAULT_KEY", aesgcm_cls: Any = None) -> None:
        if db_path.is_symlink():
            raise ValueError(f"Refusing symlink DB path: {db_path}")
        self.db_path = db_path
        self._key = key_bytes if key_bytes is not None else _load_key_bytes(key_env)
        if len(self._key) != 32:
            raise ValueError("key_bytes must be exactly 32 bytes")
        self._aesgcm_cls = aesgcm_cls
        db_path.parent.mkdir(parents=True, exist_ok=True)
        with contextlib.closing(sqlite3.connect(str(db_path))) as conn:
            conn.executescript(_SCHEMA)
            conn.commit()
        if os.name != "nt":
            try:
                os.chmod(db_path, 0o600)
            except OSError:
                pass

    def put_mapping(self, *, tenant_id: str, session_id: str, mapping: dict[str, str], ttl_s: float = 300.0) -> None:
        aad = _aad(tenant_id, session_id)
        nonce_b64, ct_b64 = _encrypt_dict(mapping, self._key, aad, aesgcm_cls=self._aesgcm_cls)
        exp = time.time() + max(1.0, float(ttl_s))
        with contextlib.closing(sqlite3.connect(str(self.db_path))) as conn:
            conn.execute(
                "INSERT OR REPLACE INTO vault_entries(tenant_id, session_id, nonce_b64, ciphertext_b64, expires_at) VALUES (?, ?, ?, ?, ?)",
                (tenant_id, session_id, nonce_b64, ct_b64, exp),
            )
            conn.commit()

    def get_mapping(self, *, tenant_id: str, session_id: str) -> dict[str, str] | None:
        now = time.time()
        with contextlib.closing(sqlite3.connect(str(self.db_path))) as conn:
            row = conn.execute(
                "SELECT nonce_b64, ciphertext_b64, expires_at FROM vault_entries WHERE tenant_id = ? AND session_id = ?",
                (tenant_id, session_id),
            ).fetchone()
            if not row:
                return None
            nonce_b64, ct_b64, exp = row
            if float(exp) <= now:
                conn.execute("DELETE FROM vault_entries WHERE tenant_id = ? AND session_id = ?", (tenant_id, session_id))
                conn.commit()
                return None
        aad = _aad(tenant_id, session_id)
        return _decrypt_dict(nonce_b64, ct_b64, self._key, aad, aesgcm_cls=self._aesgcm_cls)

    def delete_session(self, *, tenant_id: str, session_id: str) -> bool:
        with contextlib.closing(sqlite3.connect(str(self.db_path))) as conn:
            cur = conn.execute("DELETE FROM vault_entries WHERE tenant_id = ? AND session_id = ?", (tenant_id, session_id))
            conn.commit()
            return bool(cur.rowcount)

    def purge_expired(self) -> int:
        with contextlib.closing(sqlite3.connect(str(self.db_path))) as conn:
            cur = conn.execute("DELETE FROM vault_entries WHERE expires_at <= ?", (time.time(),))
            conn.commit()
            return int(cur.rowcount or 0)


class EncryptedRedisVaultStore:
    """Optional multi-process AES-256-GCM Redis Vault ([vault-encrypted] extra)."""

    def __init__(self, redis_url: str, *, key_bytes: bytes | None = None, key_env: str = "SUICUNE_VAULT_KEY") -> None:
        try:
            import redis  # type: ignore
        except ImportError as exc:
            raise MissingExtraError("Redis vault requires optional extra: pip install -e '.[vault-encrypted]'") from exc
        self._key = key_bytes if key_bytes is not None else _load_key_bytes(key_env)
        if len(self._key) != 32:
            raise ValueError("key_bytes must be exactly 32 bytes")
        self._client = redis.from_url(redis_url)

    def _rkey(self, tenant_id: str, session_id: str) -> str:
        return f"suicune:vault:{tenant_id}:{session_id}"

    def put_mapping(self, *, tenant_id: str, session_id: str, mapping: dict[str, str], ttl_s: float = 300.0) -> None:
        aad = _aad(tenant_id, session_id)
        nonce_b64, ct_b64 = _encrypt_dict(mapping, self._key, aad)
        blob = json.dumps({"n": nonce_b64, "c": ct_b64}, ensure_ascii=True)
        self._client.setex(self._rkey(tenant_id, session_id), max(1, int(ttl_s)), blob)

    def get_mapping(self, *, tenant_id: str, session_id: str) -> dict[str, str] | None:
        raw = self._client.get(self._rkey(tenant_id, session_id))
        if not raw:
            return None
        doc = json.loads(raw.decode("utf-8") if isinstance(raw, bytes) else raw)
        aad = _aad(tenant_id, session_id)
        return _decrypt_dict(doc["n"], doc["c"], self._key, aad)

    def delete_session(self, *, tenant_id: str, session_id: str) -> bool:
        return bool(self._client.delete(self._rkey(tenant_id, session_id)))
