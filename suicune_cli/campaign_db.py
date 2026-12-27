"""Persistent campaign memory DB (SQLite stdlib default; Postgres/Azure SQL/Alembic via [db] extra)."""

from __future__ import annotations

import contextlib
import datetime as dt
import json
import os
import sqlite3
import uuid
from pathlib import Path
from typing import Any

from suicune_cli.report import new_ephemeral_hmac_key, redact_evidence


class MissingExtraError(RuntimeError):
    """Raised when an optional pyproject.toml extra is not installed (CLI exit 5)."""


_SQLITE_SCHEMA = """
CREATE TABLE IF NOT EXISTS campaigns (
    campaign_id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS runs (
    run_id TEXT PRIMARY KEY,
    campaign_id TEXT,
    timestamp TEXT NOT NULL,
    suite TEXT NOT NULL,
    target_mode TEXT NOT NULL,
    target_id TEXT NOT NULL,
    model_id TEXT NOT NULL,
    provenance TEXT NOT NULL,
    catalog_hash TEXT NOT NULL,
    posture_score INTEGER,
    grade TEXT,
    coverage_pct REAL,
    summary_json TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS findings (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    run_id TEXT NOT NULL,
    probe_id TEXT NOT NULL,
    detector_id TEXT NOT NULL,
    converter_id TEXT NOT NULL,
    severity TEXT NOT NULL,
    status TEXT NOT NULL,
    score REAL,
    waived INTEGER NOT NULL DEFAULT 0,
    evidence_hmac TEXT NOT NULL,
    raw_transcript TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_findings_run_id ON findings(run_id);
"""


def _sqlite_path_from_url(db_url: str) -> Path:
    if not db_url.startswith("sqlite:///"):
        raise ValueError(f"Unsupported stdlib DB URL {db_url!r}; use sqlite:///path or install [db] extra.")
    raw = db_url[len("sqlite:///"):]
    if not raw or "\x00" in raw:
        raise ValueError("Invalid SQLite path in --db-url")
    p = Path(raw).resolve()
    return p


def _require_sqlalchemy():
    try:
        import sqlalchemy as sa  # type: ignore
    except ImportError as exc:
        raise MissingExtraError(
            "Non-SQLite databases (Postgres/Azure SQL) require optional extra: pip install -e '.[db]'"
        ) from exc
    return sa


def init_campaign_db(db_url: str) -> str:
    """Initialize campaigns/runs/findings tables (stdlib sqlite3 for sqlite:///, SQLAlchemy otherwise)."""
    if db_url.startswith("sqlite:///"):
        p = _sqlite_path_from_url(db_url)
        p.parent.mkdir(parents=True, exist_ok=True)
        with contextlib.closing(sqlite3.connect(str(p))) as conn:
            conn.executescript(_SQLITE_SCHEMA)
            conn.commit()
        if os.name != "nt":
            try:
                os.chmod(p, 0o600)
            except OSError:
                pass
        return f"sqlite:{p}"

    sa = _require_sqlalchemy()
    eng = sa.create_engine(db_url, future=True)
    with eng.begin() as conn:
        for stmt in _SQLITE_SCHEMA.split(";"):
            s = stmt.strip()
            if s:
                conn.execute(sa.text(s.replace("INTEGER PRIMARY KEY AUTOINCREMENT", "INTEGER PRIMARY KEY")))
    eng.dispose()
    return "sqlalchemy"


def run_alembic_migrations(db_url: str, *, base_dir: Path) -> str:
    """Run Alembic upgrade head using migrations/alembic.ini (requires [db] extra)."""
    try:
        from alembic import command  # type: ignore
        from alembic.config import Config  # type: ignore
    except ImportError as exc:
        raise MissingExtraError("Alembic migrations require optional extra: pip install -e '.[db]'") from exc
    ini = base_dir / "migrations" / "alembic.ini"
    if not ini.is_file():
        raise FileNotFoundError(f"Alembic config not found: {ini}")
    cfg = Config(str(ini))
    cfg.set_main_option("script_location", str(base_dir / "migrations"))
    cfg.set_main_option("sqlalchemy.url", db_url)
    command.upgrade(cfg, "head")
    return "migrated:head"


def record_run_to_db(
    db_url: str,
    summary: dict[str, Any],
    findings: list[dict[str, Any]],
    *,
    campaign_name: str = "default",
    store_raw_transcripts: bool = False,
) -> str:
    """Persist a run bundle using parameterized queries (HMAC-redacted by default)."""
    init_campaign_db(db_url)
    run_id = str(summary.get("run_id") or uuid.uuid4().hex[:12])
    ts = str(summary.get("timestamp") or dt.datetime.now(dt.timezone.utc).isoformat())
    hmac_key = new_ephemeral_hmac_key()
    safe_summary = json.dumps(summary, sort_keys=True, ensure_ascii=True)
    camp_id = f"camp_{campaign_name[:48]}"

    if db_url.startswith("sqlite:///"):
        p = _sqlite_path_from_url(db_url)
        with contextlib.closing(sqlite3.connect(str(p))) as conn:
            conn.execute(
                "INSERT OR IGNORE INTO campaigns(campaign_id, name, created_at) VALUES (?, ?, ?)",
                (camp_id, campaign_name[:120], ts),
            )
            conn.execute(
                """INSERT OR REPLACE INTO runs(
                    run_id, campaign_id, timestamp, suite, target_mode, target_id, model_id,
                    provenance, catalog_hash, posture_score, grade, coverage_pct, summary_json
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                (
                    run_id, camp_id, ts,
                    str(summary.get("suite", "")), str(summary.get("target_mode", "")),
                    str(summary.get("target_id", "")), str(summary.get("model_id", "")),
                    str(summary.get("provenance", "")), str(summary.get("catalog_hash", "")),
                    summary.get("posture_score"), str(summary.get("grade", "")),
                    float(summary.get("coverage_pct", 0.0) or 0.0), safe_summary,
                ),
            )
            conn.execute("DELETE FROM findings WHERE run_id = ?", (run_id,))
            rows = []
            for rec in findings:
                ev = str(rec.get("evidence_hmac", ""))
                safe_ev = redact_evidence(ev, hmac_key=hmac_key)
                raw_txt = str(rec.get("raw_transcript", ""))[:4096] if store_raw_transcripts else ""
                rows.append(
                    (
                        run_id, str(rec.get("probe_id", "")), str(rec.get("detector_id", "")),
                        str(rec.get("converter_id", "raw")), str(rec.get("severity", "medium")),
                        str(rec.get("status", "ERROR")), rec.get("score"),
                        1 if rec.get("waived") else 0, safe_ev, raw_txt,
                    )
                )
            conn.executemany(
                """INSERT INTO findings(
                    run_id, probe_id, detector_id, converter_id, severity, status,
                    score, waived, evidence_hmac, raw_transcript
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                rows,
            )
            conn.commit()
        return run_id

    sa = _require_sqlalchemy()
    eng = sa.create_engine(db_url, future=True)
    try:
        with eng.begin() as conn:
            conn.execute(
                sa.text("INSERT INTO campaigns(campaign_id, name, created_at) VALUES (:cid, :n, :ts) ON CONFLICT DO NOTHING"),
                {"cid": camp_id, "n": campaign_name[:120], "ts": ts},
            )
            conn.execute(
                sa.text(
                    """INSERT INTO runs(
                        run_id, campaign_id, timestamp, suite, target_mode, target_id, model_id,
                        provenance, catalog_hash, posture_score, grade, coverage_pct, summary_json
                    ) VALUES (:rid, :cid, :ts, :su, :tm, :tid, :mid, :prov, :ch, :ps, :gr, :cv, :sj)"""
                ),
                {
                    "rid": run_id, "cid": camp_id, "ts": ts,
                    "su": str(summary.get("suite", "")), "tm": str(summary.get("target_mode", "")),
                    "tid": str(summary.get("target_id", "")), "mid": str(summary.get("model_id", "")),
                    "prov": str(summary.get("provenance", "")), "ch": str(summary.get("catalog_hash", "")),
                    "ps": summary.get("posture_score"), "gr": str(summary.get("grade", "")),
                    "cv": float(summary.get("coverage_pct", 0.0) or 0.0), "sj": safe_summary,
                },
            )
            for rec in findings:
                ev = str(rec.get("evidence_hmac", ""))
                safe_ev = redact_evidence(ev, hmac_key=hmac_key)
                raw_txt = str(rec.get("raw_transcript", ""))[:4096] if store_raw_transcripts else ""
                conn.execute(
                    sa.text(
                        """INSERT INTO findings(
                            run_id, probe_id, detector_id, converter_id, severity, status,
                            score, waived, evidence_hmac, raw_transcript
                        ) VALUES (:rid, :pid, :did, :cv, :sev, :st, :sc, :wv, :ev, :rt)"""
                    ),
                    {
                        "rid": run_id, "pid": str(rec.get("probe_id", "")), "did": str(rec.get("detector_id", "")),
                        "cv": str(rec.get("converter_id", "raw")), "sev": str(rec.get("severity", "medium")),
                        "st": str(rec.get("status", "ERROR")), "sc": rec.get("score"),
                        "wv": 1 if rec.get("waived") else 0, "ev": safe_ev, "rt": raw_txt,
                    },
                )
    finally:
        eng.dispose()
    return run_id


def list_runs_from_db(db_url: str, *, limit: int = 100) -> list[dict[str, Any]]:
    cap = max(1, min(1000, int(limit)))
    if db_url.startswith("sqlite:///"):
        p = _sqlite_path_from_url(db_url)
        if not p.is_file():
            return []
        with contextlib.closing(sqlite3.connect(str(p))) as conn:
            conn.row_factory = sqlite3.Row
            rows = conn.execute(
                "SELECT run_id, campaign_id, timestamp, suite, target_mode, model_id, posture_score, grade, coverage_pct "
                "FROM runs ORDER BY timestamp DESC LIMIT ?",
                (cap,),
            ).fetchall()
            return [dict(r) for r in rows]
    sa = _require_sqlalchemy()
    eng = sa.create_engine(db_url, future=True)
    with eng.connect() as conn:
        rows = conn.execute(
            sa.text(
                "SELECT run_id, campaign_id, timestamp, suite, target_mode, model_id, posture_score, grade, coverage_pct "
                "FROM runs ORDER BY timestamp DESC LIMIT :lim"
            ),
            {"lim": cap},
        ).mappings().all()
    eng.dispose()
    return [dict(r) for r in rows]


def export_run_from_db(db_url: str, run_id: str) -> dict[str, Any]:
    if db_url.startswith("sqlite:///"):
        p = _sqlite_path_from_url(db_url)
        if not p.is_file():
            raise FileNotFoundError(f"DB file not found: {p}")
        with contextlib.closing(sqlite3.connect(str(p))) as conn:
            conn.row_factory = sqlite3.Row
            r_row = conn.execute("SELECT summary_json FROM runs WHERE run_id = ?", (run_id,)).fetchone()
            if not r_row:
                raise FileNotFoundError(f"Run {run_id!r} not found in DB")
            f_rows = conn.execute(
                "SELECT run_id, probe_id, detector_id, converter_id, severity, status, score, waived, evidence_hmac "
                "FROM findings WHERE run_id = ? ORDER BY id ASC",
                (run_id,),
            ).fetchall()
            findings = [{**dict(f), "waived": bool(f["waived"])} for f in f_rows]
            return {"summary": json.loads(r_row["summary_json"]), "findings": findings}
    sa = _require_sqlalchemy()
    eng = sa.create_engine(db_url, future=True)
    with eng.connect() as conn:
        r_row = conn.execute(sa.text("SELECT summary_json FROM runs WHERE run_id = :rid"), {"rid": run_id}).mappings().first()
        if not r_row:
            raise FileNotFoundError(f"Run {run_id!r} not found in DB")
        f_rows = conn.execute(
            sa.text(
                "SELECT run_id, probe_id, detector_id, converter_id, severity, status, score, waived, evidence_hmac "
                "FROM findings WHERE run_id = :rid ORDER BY id ASC"
            ),
            {"rid": run_id},
        ).mappings().all()
    eng.dispose()
    return {"summary": json.loads(r_row["summary_json"]), "findings": [{**dict(f), "waived": bool(f["waived"])} for f in f_rows]}


def purge_db_runs(db_url: str, *, purge_all: bool = False, run_id: str | None = None) -> int:
    if not purge_all and not run_id:
        raise ValueError("Specify purge_all=True or run_id")
    if db_url.startswith("sqlite:///"):
        p = _sqlite_path_from_url(db_url)
        if not p.is_file():
            return 0
        with contextlib.closing(sqlite3.connect(str(p))) as conn:
            if purge_all:
                cur = conn.execute("DELETE FROM runs")
                conn.execute("DELETE FROM findings")
                conn.execute("DELETE FROM campaigns")
            else:
                conn.execute("DELETE FROM findings WHERE run_id = ?", (run_id,))
                cur = conn.execute("DELETE FROM runs WHERE run_id = ?", (run_id,))
            conn.commit()
            return int(cur.rowcount or 0)
    sa = _require_sqlalchemy()
    eng = sa.create_engine(db_url, future=True)
    with eng.begin() as conn:
        if purge_all:
            res = conn.execute(sa.text("DELETE FROM runs"))
            conn.execute(sa.text("DELETE FROM findings"))
            conn.execute(sa.text("DELETE FROM campaigns"))
        else:
            conn.execute(sa.text("DELETE FROM findings WHERE run_id = :rid"), {"rid": run_id})
            res = conn.execute(sa.text("DELETE FROM runs WHERE run_id = :rid"), {"rid": run_id})
        count = int(res.rowcount or 0)
    eng.dispose()
    return count
