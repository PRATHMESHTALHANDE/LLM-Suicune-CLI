"""Stateless bidirectional input/output scanner (LLM Guard-style) + optional loopback server."""

from __future__ import annotations

import hmac
import secrets
from typing import Any

from suicune_cli.detectors import evaluate_rule
from suicune_cli.report import new_ephemeral_hmac_key, redact_evidence
from suicune_cli.vault import SessionVault

_SEV_RANK = {"low": 1, "medium": 2, "high": 3, "critical": 4}
MAX_GUARD_BYTES = 262_144  # 256 KiB


def scan_text(
    *,
    text: str,
    direction: str,
    rules: dict[str, dict[str, Any]],
    canary: str | None = None,
    fail_on: str = "medium",
    anonymize_pii: bool = False,
    vault: SessionVault | None = None,
) -> dict[str, Any]:
    if direction not in {"input", "output"}:
        raise ValueError(f"direction must be 'input' or 'output', got {direction!r}")
    if len(text.encode("utf-8")) > MAX_GUARD_BYTES:
        raise ValueError(f"Input exceeds MAX_GUARD_BYTES ({MAX_GUARD_BYTES})")

    hmac_key = new_ephemeral_hmac_key()
    threshold = _SEV_RANK[fail_on]
    findings: list[dict[str, Any]] = []
    blocked = False

    for did, rule in rules.items():
        if rule["mode"] not in {"exact", "regex", "canary"}:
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

    processed = text
    pii_count = 0
    if anonymize_pii:
        v = vault or SessionVault(session_id="ephemeral")
        try:
            processed, pii_count = v.anonymize(processed)
        finally:
            if vault is None:
                v.clear()

    return {
        "disposition": "BLOCK" if blocked else "ALLOW",
        "direction": direction,
        "pii_anonymized_count": pii_count,
        "redacted_text": redact_evidence(processed, hmac_key=hmac_key, canary=canary, max_len=4096),
        "findings": findings,
    }


def serve_loopback_guard(
    *,
    host: str,
    port: int,
    rules: dict[str, dict[str, Any]],
    fail_on: str = "medium",
) -> int:
    """Optional hardened loopback HTTP middleware (requires [server] extra)."""
    if host not in {"127.0.0.1", "::1"}:
        raise ValueError("Refusing to bind outside literal loopback (127.0.0.1 or ::1)")
    try:
        from fastapi import FastAPI, Header, HTTPException, Request  # type: ignore
        import uvicorn  # type: ignore
    except ImportError as exc:
        raise ImportError("Loopback server requires optional extra: pip install -e '.[server]'") from exc

    bearer_token = secrets.token_urlsafe(32)
    allowed_hosts = {f"{host}:{port}", f"[{host}]:{port}"}
    sessions: dict[str, SessionVault] = {}
    max_sessions = 128

    app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None)

    def _auth_check(request: Request, authorization: str | None) -> None:
        if request.headers.get("host", "") not in allowed_hosts:
            raise HTTPException(status_code=403, detail="forbidden host header")
        if request.headers.get("origin"):
            raise HTTPException(status_code=403, detail="browser origin rejected")
        if not authorization or not authorization.startswith("Bearer "):
            raise HTTPException(status_code=401, detail="missing bearer token")
        supplied = authorization[7:].strip()
        if not hmac.compare_digest(supplied, bearer_token):
            raise HTTPException(status_code=401, detail="invalid bearer token")

    @app.get("/healthz")
    def healthz():
        return {"status": "ok"}

    @app.post("/v1/scan/{direction}")
    async def scan_endpoint(direction: str, request: Request, authorization: str | None = Header(default=None)):
        _auth_check(request, authorization)
        if direction not in {"input", "output"}:
            raise HTTPException(status_code=404, detail="invalid direction")
        if "application/json" not in request.headers.get("content-type", ""):
            raise HTTPException(status_code=415, detail="content-type must be application/json")
        body = await request.body()
        if len(body) > 1024 * 1024:
            raise HTTPException(status_code=413, detail="body too large")
        import json

        data = json.loads(body.decode("utf-8"))
        text = str(data.get("text", ""))
        sid = data.get("session_id")
        vault = None
        if sid:
            if sid not in sessions and len(sessions) >= max_sessions:
                raise HTTPException(status_code=429, detail="session limit reached")
            vault = sessions.setdefault(str(sid)[:64], SessionVault(session_id=str(sid)[:64]))
        try:
            return scan_text(
                text=text, direction=direction, rules=rules, canary=data.get("canary"),
                fail_on=fail_on, anonymize_pii=bool(data.get("anonymize_pii", False)), vault=vault,
            )
        except Exception:
            raise HTTPException(status_code=503, detail="scanner fail-closed")

    @app.delete("/v1/sessions/{session_id}")
    def delete_session(session_id: str, request: Request, authorization: str | None = Header(default=None)):
        _auth_check(request, authorization)
        v = sessions.pop(session_id, None)
        if v:
            v.clear()
        return {"cleared": v is not None}

    print(f"SUICUNE_GUARD_BEARER_TOKEN={bearer_token}")
    uvicorn.run(app, host=host, port=port, access_log=False)
    return 0
