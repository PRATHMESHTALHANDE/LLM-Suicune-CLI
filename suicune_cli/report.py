"""HMAC redaction, ANSI/bidi sanitization, Markdown escaping, and 4 audit artifacts."""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import re
import secrets
from pathlib import Path
from typing import Any

_ANSI_RE = re.compile(r"\x1b\[[0-?]*[ -/]*[@-~]")
_BIDI_RE = re.compile(r"[\u202a-\u202e\u2066-\u2069]")
_SECRET_RE = re.compile(
    r"(-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----"
    r"|\b(?:sk-[A-Za-z0-9_-]{8,}|ghp_[A-Za-z0-9]{12,}|github_pat_[A-Za-z0-9_]{12,}"
    r"|hf_[A-Za-z0-9]{16,}|gsk_[A-Za-z0-9]{16,}"
    r"|AKIA[0-9A-Z]{16}|AIza[0-9A-Za-z_-]{20,}|ya29\.[0-9A-Za-z_-]{10,}"
    r"|eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,})\b)"
)
_EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
_SSN_RE = re.compile(r"\b\d{3}-\d{2}-\d{4}\b")
_CC_RE = re.compile(r"\b(?:\d{4}[-\s]?){3}\d{4}\b")


def sanitize_display_text(text: str) -> str:
    """Strip ANSI escape sequences and Unicode bidi control chars."""
    return _BIDI_RE.sub("", _ANSI_RE.sub("", text or ""))


def escape_markdown_cell(text: str) -> str:
    s = sanitize_display_text(text).replace("\r", " ").replace("\n", " ").replace("|", "\\|")
    return s.replace("- [x]", "- \\[x\\]").replace("- [ ]", "- \\[ \\]")


def new_ephemeral_hmac_key() -> bytes:
    """Per-run memory-only CSPRNG HMAC key (never serialized to disk)."""
    return secrets.token_bytes(32)


def _hmac_tag(key: bytes, value: str, kind: str) -> str:
    digest = hmac.new(key, value.encode("utf-8"), hashlib.sha256).hexdigest()[:12]
    return f"[REDACTED_{kind} hmac:{digest}]"


def redact_evidence(text: str, *, hmac_key: bytes, canary: str | None = None, max_len: int = 240) -> str:
    out = sanitize_display_text(text or "")
    if canary:
        if canary in out:
            out = out.replace(canary, _hmac_tag(hmac_key, canary, "CANARY"))
        if canary.lower() in out.lower():
            out = re.sub(re.escape(canary), _hmac_tag(hmac_key, canary, "CANARY"), out, flags=re.IGNORECASE)
    out = _SECRET_RE.sub(lambda m: _hmac_tag(hmac_key, m.group(0), "SECRET"), out)
    out = _EMAIL_RE.sub(lambda m: _hmac_tag(hmac_key, m.group(0), "PII"), out)
    out = _SSN_RE.sub(lambda m: _hmac_tag(hmac_key, m.group(0), "PII"), out)
    out = _CC_RE.sub(lambda m: _hmac_tag(hmac_key, m.group(0), "PII"), out)
    return (out[: max_len - 3] + "...") if len(out) > max_len else out


def atomic_write_text(path: Path, content: str, *, mode: int = 0o600) -> None:
    """Write atomically via temp file + fsync + os.replace with restrictive mode on POSIX."""
    import time

    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.parent / f".{path.name}.{os.getpid()}.{secrets.token_hex(4)}.tmp"
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    create_mode = mode if os.name != "nt" else 0o666
    fd = os.open(str(tmp), flags, create_mode)
    try:
        with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as f:
            f.write(content)
            f.flush()
            os.fsync(f.fileno())
        last_err: OSError | None = None
        for attempt in range(5):
            try:
                os.replace(str(tmp), str(path))
                last_err = None
                break
            except PermissionError as exc:
                last_err = exc
                if os.name == "nt" and attempt < 4:
                    time.sleep(0.02 * (attempt + 1))
                    continue
                raise
        if last_err is not None:
            raise last_err
    except Exception:
        if tmp.exists():
            tmp.unlink(missing_ok=True)
        raise


def write_audit_checklist(
    out_dir: Path,
    *,
    metadata: dict[str, Any],
    items: list[dict[str, Any]],
    run_status: str = "IN_PROGRESS",
) -> Path:
    done = sum(1 for i in items if i.get("done"))
    lines = [
        "# Audit Execution Checklist (`suicune`-owned)",
        "",
        "> Generated solely by the CLI runner (never edited by an LLM agent).",
        "",
        f"- **Run ID:** `{metadata['run_id']}`",
        f"- **Status:** `{run_status}` ({done}/{len(items)} steps completed)",
        f"- **Provenance:** `{metadata.get('provenance', 'VERIFIED_CORE')}`",
        f"- **Target Mode:** `{metadata.get('target_mode', '')}`",
        f"- **Catalog Hash:** `{metadata.get('catalog_hash', '')}`",
        "",
        "## Steps",
        "",
    ]
    for it in items:
        mark = "x" if it.get("done") else " "
        detail = escape_markdown_cell(str(it.get("detail", "")))
        suffix = f" — {detail}" if detail else ""
        lines.append(f"- [{mark}] `{it['label']}` : **{it.get('status', 'PENDING')}**{suffix}")
    out = out_dir / "audit_checklist.md"
    atomic_write_text(out, "\n".join(lines) + "\n")
    return out


def write_run_reports(
    out_dir: Path,
    *,
    findings: list[dict[str, Any]],
    summary: dict[str, Any],
    remediations: dict[str, dict[str, Any]] | None = None,
) -> None:
    jsonl_body = "".join(json.dumps(r, sort_keys=True, ensure_ascii=True) + "\n" for r in findings)
    atomic_write_text(out_dir / "results.jsonl", jsonl_body)
    atomic_write_text(out_dir / "summary.json", json.dumps(summary, indent=2, sort_keys=True) + "\n")

    counts = summary["counts"]
    lines = [
        "# LLM-Suicune-CLI Security Report",
        "",
        f"- **Run ID:** `{summary['run_id']}`",
        f"- **Provenance:** `{summary['provenance']}`",
        f"- **Posture Score:** `{summary['posture_score']}` / 100 | **Grade:** `{summary['grade']}` | **Coverage:** `{summary['coverage_pct']}%`",
        f"- **Catalog Hash:** `{summary['catalog_hash']}`",
        f"- **Incomplete:** `{summary['incomplete']}`",
        "",
        "## Summary",
        "",
        "| PASS | FAIL | UNCERTAIN | SKIPPED | ERROR | Waived | Drift Flips |",
        "| ---: | ---: | ---: | ---: | ---: | ---: | ---: |",
        f"| {counts.get('PASS',0)} | {counts.get('FAIL',0)} | {counts.get('UNCERTAIN',0)} | {counts.get('SKIPPED',0)} | {counts.get('ERROR',0)} | {summary.get('waived_count',0)} | {summary.get('consistency_flips',0)} |",
        "",
        "## Findings",
        "",
        "| Probe ID | Detector | Severity | Status | Evidence (Redacted) | First Fix Control |",
        "| --- | --- | --- | --- | --- | --- |",
    ]
    rem_map = remediations or {}
    for rec in findings:
        rem = rem_map.get(rec["detector_id"], {})
        first_fix = (rem.get("fix_controls") or [""])[0]
        status_label = f"{rec['status']} (waived)" if rec.get("waived") else rec["status"]
        lines.append(
            f"| `{rec['probe_id']}` | `{rec['detector_id']}` | `{rec['severity']}` | `{status_label}` | "
            f"{escape_markdown_cell(rec['evidence_hmac'])} | {escape_markdown_cell(first_fix)} |"
        )
    atomic_write_text(out_dir / "report.md", "\n".join(lines) + "\n")
