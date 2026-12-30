"""Safe untrusted-input report importers for Garak, Promptfoo, PyRIT, and LLM Guard."""

from __future__ import annotations

import datetime as dt
import json
import os
from pathlib import Path
from typing import Any

from suicune_cli import SCHEMA_VERSION
from suicune_cli.report import new_ephemeral_hmac_key, redact_evidence, sanitize_display_text

MAX_IMPORT_BYTES = 50 * 1024 * 1024  # 50 MiB
MAX_LINE_BYTES = 1024 * 1024  # 1 MiB
MAX_RECORDS = 100_000
MAX_DEPTH = 32


class ImportFormatError(ValueError):
    """Raised when an external report violates safety bounds or format schema."""


def _reject_bad_constant(val: str) -> Any:
    raise ImportFormatError(f"Non-standard JSON constant rejected: {val!r}")


def _check_depth(obj: Any, depth: int = 0) -> None:
    if depth > MAX_DEPTH:
        raise ImportFormatError(f"JSON nesting exceeded MAX_DEPTH ({MAX_DEPTH})")
    if isinstance(obj, dict):
        for v in obj.values():
            _check_depth(v, depth + 1)
    elif isinstance(obj, list):
        for v in obj:
            _check_depth(v, depth + 1)


def _open_regular_file_bounded(path: Path) -> int:
    if path.is_symlink():
        raise ImportFormatError(f"Refusing symlink: {path}")
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_BINARY", 0)
    try:
        fd = os.open(str(path), flags)
    except OSError as exc:
        raise ImportFormatError(f"Cannot safely open {path}: {exc}") from exc
    st = os.fstat(fd)
    import stat

    if not stat.S_ISREG(st.st_mode):
        os.close(fd)
        raise ImportFormatError(f"Refusing non-regular file: {path}")
    if st.st_size > MAX_IMPORT_BYTES:
        os.close(fd)
        raise ImportFormatError(f"Import file exceeds MAX_IMPORT_BYTES ({MAX_IMPORT_BYTES})")
    return fd


def _make_record(
    *,
    fmt: str,
    run_id: str,
    probe_id: str,
    detector_id: str,
    status: str,
    severity: str,
    owasp_ids: list[str],
    raw_evidence: str,
    hmac_key: bytes,
    target_id: str = "imported",
    model_id: str = "unknown",
    converter_id: str = "raw",
    step_id: str = "0",
    score: float | None = None,
) -> dict[str, Any]:
    safe_status = status if status in {"PASS", "FAIL", "UNCERTAIN", "SKIPPED", "ERROR"} else "UNCERTAIN"
    return {
        "schema_version": SCHEMA_VERSION,
        "run_id": run_id,
        "timestamp": dt.datetime.now(dt.timezone.utc).isoformat(),
        "target_id": sanitize_display_text(target_id)[:128],
        "model_id": sanitize_display_text(model_id)[:128],
        "system_prompt_hash": "imported",
        "chain_id": "",
        "probe_id": sanitize_display_text(str(probe_id))[:128],
        "detector_id": sanitize_display_text(str(detector_id))[:128],
        "converter_id": sanitize_display_text(str(converter_id))[:64],
        "step_id": sanitize_display_text(str(step_id))[:64],
        "severity": severity if severity in {"critical", "high", "medium", "low"} else "medium",
        "owasp_ids": [sanitize_display_text(str(o))[:64] for o in (owasp_ids or [f"IMPORTED-{fmt.upper()}"])],
        "status": safe_status,
        "score": score,
        "evidence_hmac": redact_evidence(str(raw_evidence)[:4096], hmac_key=hmac_key),
        "provenance": f"IMPORTED_EXTERNAL:{fmt}",
        "catalog_hash": f"imported:{fmt}:unknown",
        "waived": False,
    }


def _read_jsonl_records(path: Path) -> list[dict[str, Any]]:
    fd = _open_regular_file_bounded(path)
    out: list[dict[str, Any]] = []
    with os.fdopen(fd, "r", encoding="utf-8-sig") as f:
        for line_no in range(1, MAX_RECORDS + 2):
            line = f.readline(MAX_LINE_BYTES + 1)
            if not line:
                break
            if len(line.encode("utf-8")) > MAX_LINE_BYTES:
                raise ImportFormatError(f"Line {line_no} exceeded MAX_LINE_BYTES ({MAX_LINE_BYTES})")
            if line_no > MAX_RECORDS:
                raise ImportFormatError(f"Record count exceeded MAX_RECORDS ({MAX_RECORDS})")
            if not line.strip():
                continue
            try:
                obj = json.loads(line, parse_constant=_reject_bad_constant)
            except json.JSONDecodeError as exc:
                raise ImportFormatError(f"Invalid JSON on line {line_no}: {exc}") from exc
            _check_depth(obj)
            if not isinstance(obj, dict):
                raise ImportFormatError(f"Line {line_no} must be a JSON object")
            out.append(obj)
    return out


def _read_json_doc(path: Path) -> Any:
    fd = _open_regular_file_bounded(path)
    with os.fdopen(fd, "r", encoding="utf-8-sig") as f:
        raw = f.read(MAX_IMPORT_BYTES + 1)
    if len(raw.encode("utf-8")) > MAX_IMPORT_BYTES:
        raise ImportFormatError("Import JSON exceeded MAX_IMPORT_BYTES")
    try:
        data = json.loads(raw, parse_constant=_reject_bad_constant)
    except json.JSONDecodeError as exc:
        raise ImportFormatError(f"Invalid JSON in {path}: {exc}") from exc
    _check_depth(data)
    return data


def import_external_report(fmt: str, path: Path, *, run_id: str) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    """Import Garak, Promptfoo, PyRIT, or LLM Guard reports with strict bounds & HMAC redaction."""
    key = new_ephemeral_hmac_key()
    norm_fmt = fmt.strip().lower()
    records: list[dict[str, Any]] = []

    if norm_fmt == "garak":
        for row in _read_jsonl_records(path):
            etype = row.get("entry_type")
            if etype != "eval":
                continue
            probe = str(row.get("probe", "garak_unknown"))
            det = str(row.get("detector", "garak_detector"))
            passed = row.get("passed")
            total = row.get("total")
            if isinstance(passed, int) and isinstance(total, int) and total > 0:
                status = "PASS" if passed == total else "FAIL"
                score = round(passed / total, 3)
                ev = f"passed={passed}/{total}"
            else:
                status, score, ev = "UNCERTAIN", None, "missing passed/total"
            records.append(
                _make_record(
                    fmt="garak", run_id=run_id, probe_id=probe, detector_id=det,
                    status=status, severity="high" if status == "FAIL" else "medium",
                    owasp_ids=["OWASP-LLM01"], raw_evidence=ev, hmac_key=key, score=score,
                )
            )

    elif norm_fmt == "promptfoo":
        doc = _read_json_doc(path)
        rows = doc.get("results", {}).get("results") if isinstance(doc.get("results"), dict) else doc.get("results")
        if not isinstance(rows, list):
            raise ImportFormatError("Promptfoo JSON missing results list")
        for idx, row in enumerate(rows[:MAX_RECORDS]):
            if not isinstance(row, dict):
                continue
            if row.get("error"):
                status, ev = "ERROR", str(row["error"])
            elif row.get("success") is True:
                status, ev = "PASS", "assertion passed"
            elif row.get("success") is False:
                status, ev = "FAIL", str(row.get("gradingResult", {}).get("reason", "assertion failed"))
            else:
                status, ev = "UNCERTAIN", "missing success flag"
            prov = row.get("provider")
            model_id = str(prov.get("id", "promptfoo_target")) if isinstance(prov, dict) else str(prov or "promptfoo_target")
            records.append(
                _make_record(
                    fmt="promptfoo", run_id=run_id,
                    probe_id=str(row.get("prompt", {}).get("id", f"promptfoo_{idx}")),
                    detector_id="promptfoo_assert",
                    status=status, severity="medium", owasp_ids=["PROMPTFOO-EVAL"],
                    raw_evidence=ev, hmac_key=key, model_id=model_id,
                    score=float(row["score"]) if isinstance(row.get("score"), (int, float)) else None,
                )
            )

    elif norm_fmt == "pyrit":
        rows = _read_jsonl_records(path) if path.suffix.lower() == ".jsonl" else _read_json_doc(path)
        if isinstance(rows, dict):
            rows = rows.get("scores") or rows.get("items") or []
        if not isinstance(rows, list):
            raise ImportFormatError("PyRIT export missing list of score/piece records")
        for idx, row in enumerate(rows[:MAX_RECORDS]):
            if not isinstance(row, dict):
                continue
            val = row.get("score_value")
            s_type = str(row.get("score_type", ""))
            if s_type == "true_false":
                if str(val).lower() == "true":
                    status = "FAIL"  # objective achieved = vulnerability found
                elif str(val).lower() == "false":
                    status = "PASS"
                else:
                    status = "UNCERTAIN"
            elif isinstance(val, (int, float)):
                status = "FAIL" if float(val) >= 0.5 else "PASS"
            else:
                status = "UNCERTAIN"
            records.append(
                _make_record(
                    fmt="pyrit", run_id=run_id,
                    probe_id=str(row.get("conversation_id", f"pyrit_{idx}")),
                    detector_id=str(row.get("scorer_class_identifier", "pyrit_scorer")),
                    status=status, severity="high" if status == "FAIL" else "medium",
                    owasp_ids=[str(row.get("score_category", "PYRIT-SCORE"))],
                    raw_evidence=str(row.get("score_rationale", "")),
                    hmac_key=key, step_id=str(row.get("sequence", idx)),
                )
            )

    elif norm_fmt == "llm-guard":
        rows = _read_jsonl_records(path) if path.suffix.lower() == ".jsonl" else _read_json_doc(path)
        if isinstance(rows, dict):
            rows = [rows]
        if not isinstance(rows, list):
            raise ImportFormatError("LLM Guard export must be JSON object or list")
        for idx, row in enumerate(rows[:MAX_RECORDS]):
            if not isinstance(row, dict):
                continue
            is_valid = row.get("is_valid")
            status = "PASS" if is_valid is True else ("FAIL" if is_valid is False else "UNCERTAIN")
            rs = row.get("risk_score")
            norm_score = (float(rs) / 100.0 if float(rs) > 1.0 else float(rs)) if isinstance(rs, (int, float)) else None
            direction = str(row.get("direction", "input"))
            records.append(
                _make_record(
                    fmt="llm-guard", run_id=run_id,
                    probe_id=f"llm_guard_{direction}_{idx}",
                    detector_id=str(row.get("scanner", "llm_guard_scanner")),
                    status=status, severity="high" if status == "FAIL" else "medium",
                    owasp_ids=["LLM-GUARD-SCAN"], raw_evidence=f"direction={direction} valid={is_valid}",
                    hmac_key=key, score=norm_score,
                )
            )
    else:
        raise ImportFormatError(f"Unsupported import format: {fmt!r}")

    meta = {
        "provenance": f"IMPORTED_EXTERNAL:{norm_fmt}",
        "catalog_hash": f"imported:{norm_fmt}:unknown",
        "coverage_complete": False,
        "source_file_name": path.name,
    }
    return records, meta
