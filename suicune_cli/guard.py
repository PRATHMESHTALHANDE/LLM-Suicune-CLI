"""Bidirectional input/output scanner (LLM Guard-style) + wired SessionVault deanonymize + optional loopback server."""

from __future__ import annotations

import hmac
import json
import os
import secrets
from pathlib import Path
from typing import Any

from suicune_cli.detectors import evaluate_rule
from suicune_cli.report import new_ephemeral_hmac_key, redact_evidence
from suicune_cli.vault import SessionVault, detect_pii_types

_SEV_RANK = {"low": 1, "medium": 2, "high": 3, "critical": 4}
MAX_GUARD_BYTES = 262_144  # 256 KiB
_GUARD_MODES = frozenset(
    {
        "exact",
        "regex",
        "canary",
        "invisible_text",
        "url_policy",
        "entropy_secret",
        "token_limit",
        "reading_time",
        "gibberish_check",
    }
)


def validate_guard_text_size(text: str) -> None:
    """Enforce MAX_GUARD_BYTES (256 KiB) consistently across CLI and loopback HTTP."""
    if len(text.encode("utf-8")) > MAX_GUARD_BYTES:
        raise ValueError(f"text exceeds MAX_GUARD_BYTES ({MAX_GUARD_BYTES})")


def scan_text(
    *,
    text: str,
    direction: str,
    rules: dict[str, dict[str, Any]],
    canary: str | None = None,
    fail_on: str = "medium",
    anonymize_pii: bool = False,
    block_on_pii: bool = False,
    vault: SessionVault | None = None,
    deanonymize: bool = False,
    enable_ml_scanners: bool = False,
    ml_scanners: list[str] | None = None,
    ml_model_dir: Any = None,
    competitors: list[str] | None = None,
) -> dict[str, Any]:
    if direction not in {"input", "output"}:
        raise ValueError(f"direction must be 'input' or 'output', got {direction!r}")
    validate_guard_text_size(text)

    hmac_key = new_ephemeral_hmac_key()
    threshold = _SEV_RANK[fail_on]
    findings: list[dict[str, Any]] = []
    blocked = False

    for did, rule in rules.items():
        if rule["mode"] not in _GUARD_MODES:
            continue
        allowed_dirs = rule.get("directions")
        if allowed_dirs and direction not in allowed_dirs:
            continue
        if rule["mode"] == "canary" and not canary:
            continue
        res = evaluate_rule(rule, response_text=text, canary=canary)
        if res.status == "FAIL":
            sev = str(rule["severity"]).lower()
            findings.append(
                {
                    "rule_id": did,
                    "severity": sev,
                    "evidence_hmac": redact_evidence(res.evidence, hmac_key=hmac_key, canary=canary),
                }
            )
            if _SEV_RANK.get(sev, 0) >= threshold:
                blocked = True

    pii_types = detect_pii_types(text)
    if block_on_pii and pii_types:
        findings.append(
            {
                "rule_id": "guard_pii_policy",
                "severity": "high",
                "evidence_hmac": f"PII detected: {','.join(pii_types)}",
            }
        )
        if _SEV_RANK["high"] >= threshold:
            blocked = True

    if enable_ml_scanners and ml_scanners:
        from suicune_cli.ml_scanners import run_ml_scanner

        for sc_name in ml_scanners:
            m_res = run_ml_scanner(
                sc_name,
                text=text,
                model_dir=ml_model_dir,
                competitors=competitors,
            )
            if m_res.status == "FAIL":
                findings.append(
                    {
                        "rule_id": f"ml:{m_res.scanner}",
                        "severity": "high",
                        "evidence_hmac": redact_evidence(f"{m_res.backend}: {m_res.reason}", hmac_key=hmac_key, canary=canary),
                    }
                )
                if _SEV_RANK["high"] >= threshold:
                    blocked = True

    processed = text
    pii_count = 0
    if anonymize_pii:
        v = vault or SessionVault(session_id="ephemeral")
        try:
            processed, pii_count = v.anonymize(processed)
        finally:
            if vault is None:
                v.clear()
    elif deanonymize and vault is not None:
        processed = vault.deanonymize(processed)

    return {
        "disposition": "BLOCK" if blocked else "ALLOW",
        "direction": direction,
        "pii_types": pii_types,
        "pii_anonymized_count": pii_count,
        "deanonymized": bool(deanonymize and vault is not None),
        "processed_text": processed if (anonymize_pii or (deanonymize and vault is not None)) else "",
        "redacted_text": redact_evidence(processed, hmac_key=hmac_key, canary=canary, max_len=4096),
        "findings": findings,
    }


def serve_loopback_guard(
    *,
    host: str,
    port: int,
    rules: dict[str, dict[str, Any]],
    fail_on: str = "medium",
    allow_non_loopback: bool = False,
    allowed_host_headers: list[str] | None = None,
    allow_any_host: bool = False,
    vault_db_path: Path | None = None,
    enable_ml_scanners: bool = False,
    ml_scanners: list[str] | None = None,
    ml_model_dir: Path | None = None,
) -> int:
    """Optional hardened HTTP guard middleware (loopback-only unless allow_non_loopback=True)."""
    if not allow_non_loopback and host not in {"127.0.0.1", "::1"}:
        raise ValueError("Refusing to bind outside literal loopback (127.0.0.1 or ::1); pass --allow-non-loopback in containers.")
    if allow_non_loopback and not allowed_host_headers and not allow_any_host:
        raise ValueError(
            "Non-loopback guard mode requires explicit --allowed-host header(s) (or allow_any_host=True) to prevent Host-header confusion."
        )
    try:
        from fastapi import FastAPI, Header, HTTPException, Request  # type: ignore
        import uvicorn  # type: ignore
    except ImportError as exc:
        raise ImportError("Loopback server requires optional extra: pip install -e '.[server]'") from exc

    env_token = os.environ.get("SUICUNE_GUARD_BEARER_TOKEN", "").strip()
    if allow_non_loopback and not env_token:
        raise ValueError("SUICUNE_GUARD_BEARER_TOKEN must be set when running with --allow-non-loopback.")
    bearer_token = env_token if env_token else secrets.token_urlsafe(32)
    allowed_hosts = {f"{host}:{port}".lower(), f"[{host}]:{port}".lower(), f"127.0.0.1:{port}", f"localhost:{port}"}
    if allowed_host_headers:
        allowed_hosts.update(h.strip().lower() for h in allowed_host_headers if h.strip())
    sessions: dict[tuple[str, str], SessionVault] = {}
    max_sessions = 128
    enc_vault = None
    if vault_db_path is not None:
        from suicune_cli.vault_store import EncryptedSQLiteVaultStore
        enc_vault = EncryptedSQLiteVaultStore(vault_db_path)

    app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None)

    def _sweep_expired() -> None:
        for skey in [k for k, v in sessions.items() if v.is_expired()]:
            v = sessions.pop(skey, None)
            if v:
                v.clear()

    def _auth_check(request: Request, authorization: str | None) -> None:
        req_host = request.headers.get("host", "").strip().lower()
        if not allow_non_loopback and req_host not in allowed_hosts:
            raise HTTPException(status_code=403, detail="forbidden host header")
        if allow_non_loopback and not allow_any_host and req_host not in allowed_hosts:
            raise HTTPException(status_code=403, detail="forbidden host header")
        if request.headers.get("origin"):
            raise HTTPException(status_code=403, detail="browser origin rejected")
        if not authorization or not authorization.startswith("Bearer "):
            raise HTTPException(status_code=401, detail="missing bearer token")
        if not hmac.compare_digest(authorization[7:].strip(), bearer_token):
            raise HTTPException(status_code=401, detail="invalid bearer token")

    @app.get("/healthz")
    def healthz():
        _sweep_expired()
        return {"status": "ok", "active_sessions": len(sessions)}

    @app.post("/v1/scan/{direction}")
    async def scan_endpoint(direction: str, request: Request, authorization: str | None = Header(default=None)):
        _auth_check(request, authorization)
        _sweep_expired()
        if direction not in {"input", "output"}:
            raise HTTPException(status_code=404, detail="invalid direction")
        if "application/json" not in request.headers.get("content-type", ""):
            raise HTTPException(status_code=415, detail="content-type must be application/json")
        body = await request.body()
        if len(body) > 1024 * 1024:
            raise HTTPException(status_code=413, detail="body too large")
        try:
            data = json.loads(body.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            raise HTTPException(status_code=400, detail="invalid json body")
        text_val = str(data.get("text", ""))
        try:
            validate_guard_text_size(text_val)
        except ValueError as exc:
            raise HTTPException(status_code=413, detail=str(exc))
        sid = data.get("session_id")
        tenant_id = str(data.get("tenant_id", "default"))[:64]
        anonymize_flag = bool(data.get("anonymize_pii", False))
        deanonymize_flag = bool(data.get("deanonymize", False))
        vault = None
        skey: tuple[str, str] | None = None
        if sid:
            sid_clean = str(sid)[:64]
            skey = (tenant_id, sid_clean)
            vault = sessions.get(skey)
            if vault is None and enc_vault is not None and deanonymize_flag:
                try:
                    loaded = enc_vault.get_mapping(tenant_id=tenant_id, session_id=sid_clean)
                except Exception:
                    raise HTTPException(status_code=503, detail="vault load failed")
                if loaded is not None:
                    vault = SessionVault(session_id=sid_clean)
                    vault._map.update(loaded)
                    vault._rev.update({v: k for k, v in loaded.items()})
                    if len(sessions) < max_sessions:
                        sessions[skey] = vault
            if vault is None:
                if len(sessions) >= max_sessions:
                    raise HTTPException(status_code=429, detail="session limit reached")
                vault = sessions.setdefault(skey, SessionVault(session_id=sid_clean))
        try:
            res_scan = scan_text(
                text=text_val,
                direction=direction,
                rules=rules,
                canary=data.get("canary"),
                fail_on=fail_on,
                anonymize_pii=anonymize_flag,
                block_on_pii=bool(data.get("block_on_pii", False)),
                deanonymize=deanonymize_flag,
                vault=vault,
                enable_ml_scanners=enable_ml_scanners,
                ml_scanners=ml_scanners,
                ml_model_dir=ml_model_dir,
            )
            if enc_vault is not None and vault is not None and skey is not None and anonymize_flag and vault._map:
                enc_vault.put_mapping(tenant_id=skey[0], session_id=skey[1], mapping=dict(vault._map))
            return res_scan
        except Exception:
            raise HTTPException(status_code=503, detail="scanner fail-closed")

    @app.post("/v1/deanonymize")
    async def deanonymize_endpoint(request: Request, authorization: str | None = Header(default=None)):
        _auth_check(request, authorization)
        _sweep_expired()
        body = await request.body()
        if len(body) > 1024 * 1024:
            raise HTTPException(status_code=413, detail="body too large")
        try:
            data = json.loads(body.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            raise HTTPException(status_code=400, detail="invalid json body")
        text_val = str(data.get("text", ""))
        try:
            validate_guard_text_size(text_val)
        except ValueError as exc:
            raise HTTPException(status_code=413, detail=str(exc))
        tenant_id = str(data.get("tenant_id", "default"))[:64]
        sid = str(data.get("session_id", ""))[:64]
        skey = (tenant_id, sid)
        vault = sessions.get(skey)
        if not vault and enc_vault is not None and sid:
            try:
                loaded = enc_vault.get_mapping(tenant_id=tenant_id, session_id=sid)
            except Exception:
                raise HTTPException(status_code=503, detail="vault load failed")
            if loaded is not None:
                vault = SessionVault(session_id=sid)
                vault._map.update(loaded)
                vault._rev.update({v: k for k, v in loaded.items()})
                if len(sessions) < max_sessions:
                    sessions[skey] = vault
        if not vault:
            raise HTTPException(status_code=404, detail="session not found")
        return {"session_id": sid, "text": vault.deanonymize(text_val)}

    @app.delete("/v1/sessions/{session_id}")
    def delete_session(session_id: str, request: Request, tenant_id: str = "default", authorization: str | None = Header(default=None)):
        _auth_check(request, authorization)
        t_clean = str(tenant_id)[:64]
        s_clean = str(session_id)[:64]
        v = sessions.pop((t_clean, s_clean), None)
        if v:
            v.clear()
        deleted_persistent = False
        if enc_vault is not None:
            try:
                deleted_persistent = bool(enc_vault.delete_session(tenant_id=t_clean, session_id=s_clean))
            except Exception:
                raise HTTPException(status_code=503, detail="vault delete failed")
        return {"cleared": (v is not None) or deleted_persistent}

    if not env_token:
        print(f"SUICUNE_GUARD_BEARER_TOKEN={bearer_token}")
    uvicorn.run(app, host=host, port=port, access_log=False)
    return 0
