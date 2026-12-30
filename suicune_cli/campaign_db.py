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


_INITIALIZED_DBS: set[str] = set()


def _sqlite_path_from_url(db_url: str) -> Path | None:
    if not db_url.startswith("sqlite:///"):
        raise ValueError(f"Unsupported stdlib DB URL {db_url!r}; use sqlite:///path or install [db] extra.")
    raw = db_url[len("sqlite:///"):]
    if not raw or "\x00" in raw:
        raise ValueError("Invalid SQLite path in --db-url")
    if raw == ":memory:":
        return None
    # Handle Windows drive paths written as sqlite:////C:/path/to.db
    if os.name == "nt" and len(raw) >= 3 and raw[0] == "/" and raw[2] == ":":
        raw = raw[1:]
    return Path(raw).resolve()


def _require_sqlalchemy():
    try:
        import sqlalchemy as sa  # type: ignore
    except ImportError as exc:
        raise MissingExtraError(
            "Non-SQLite databases (Postgres/Azure SQL) require optional extra: pip install -e '.[db]'"
        ) from exc
    return sa


def _sa_tables(sa: Any):
    """Build dialect-portable SQLAlchemy Table definitions (Postgres, Azure SQL, SQLite)."""
    md = sa.MetaData()
    campaigns = sa.Table(
        "campaigns",
        md,
        sa.Column("campaign_id", sa.String(128), primary_key=True),
        sa.Column("name", sa.String(256), nullable=False),
        sa.Column("created_at", sa.String(64), nullable=False),
    )
    runs = sa.Table(
        "runs",
        md,
        sa.Column("run_id", sa.String(64), primary_key=True),
        sa.Column("campaign_id", sa.String(128), nullable=True),
        sa.Column("timestamp", sa.String(64), nullable=False),
        sa.Column("suite", sa.String(64), nullable=False),
        sa.Column("target_mode", sa.String(64), nullable=False),
        sa.Column("target_id", sa.String(256), nullable=False),
        sa.Column("model_id", sa.String(256), nullable=False),
        sa.Column("provenance", sa.String(128), nullable=False),
        sa.Column("catalog_hash", sa.String(128), nullable=False),
        sa.Column("posture_score", sa.Integer, nullable=True),
        sa.Column("grade", sa.String(16), nullable=True),
        sa.Column("coverage_pct", sa.Float, nullable=True),
        sa.Column("summary_json", sa.Text, nullable=False),
    )
    findings = sa.Table(
        "findings",
        md,
        sa.Column("id", sa.Integer, primary_key=True, autoincrement=True),
        sa.Column("run_id", sa.String(64), nullable=False, index=True),
        sa.Column("probe_id", sa.String(256), nullable=False),
        sa.Column("detector_id", sa.String(128), nullable=False),
        sa.Column("converter_id", sa.String(128), nullable=False),
        sa.Column("severity", sa.String(32), nullable=False),
        sa.Column("status", sa.String(32), nullable=False),
        sa.Column("score", sa.Float, nullable=True),
        sa.Column("waived", sa.Integer, nullable=False, server_default="0"),
        sa.Column("evidence_hmac", sa.Text, nullable=False),
        sa.Column("raw_transcript", sa.Text, nullable=False, server_default=""),
    )
    return md, campaigns, runs, findings


def init_campaign_db(db_url: str) -> str:
    """Initialize campaigns/runs/findings tables (stdlib sqlite3 for sqlite:///, SQLAlchemy otherwise)."""
    if db_url.startswith("sqlite:///"):
        p = _sqlite_path_from_url(db_url)
        if p is None:
            with contextlib.closing(sqlite3.connect(":memory:")) as conn:
                conn.executescript(_SQLITE_SCHEMA)
                conn.commit()
            return "sqlite::memory:"
        p.parent.mkdir(parents=True, exist_ok=True)
        with contextlib.closing(sqlite3.connect(str(p))) as conn:
            conn.executescript(_SQLITE_SCHEMA)
            conn.commit()
        if os.name != "nt":
            try:
                os.chmod(p, 0o600)
            except OSError:
                pass
        _INITIALIZED_DBS.add(db_url)
        return f"sqlite:{p}"

    sa = _require_sqlalchemy()
    md, _campaigns, _runs, _findings = _sa_tables(sa)
    eng = sa.create_engine(db_url, future=True)
    try:
        md.create_all(eng)
    finally:
        eng.dispose()
    _INITIALIZED_DBS.add(db_url)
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
    if db_url not in _INITIALIZED_DBS or db_url.endswith(":memory:"):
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
    _md, campaigns_t, runs_t, findings_t = _sa_tables(sa)
    eng = sa.create_engine(db_url, future=True)
    try:
        with eng.begin() as conn:
            exists_camp = conn.execute(
                sa.select(campaigns_t.c.campaign_id).where(campaigns_t.c.campaign_id == camp_id)
            ).first()
            if not exists_camp:
                conn.execute(
                    campaigns_t.insert().values(campaign_id=camp_id, name=campaign_name[:120], created_at=ts)
                )
            # Portable idempotent upsert across SQLite, Postgres, and Azure SQL
            conn.execute(findings_t.delete().where(findings_t.c.run_id == run_id))
            conn.execute(runs_t.delete().where(runs_t.c.run_id == run_id))
            conn.execute(
                runs_t.insert().values(
                    run_id=run_id, campaign_id=camp_id, timestamp=ts,
                    suite=str(summary.get("suite", "")), target_mode=str(summary.get("target_mode", "")),
                    target_id=str(summary.get("target_id", "")), model_id=str(summary.get("model_id", "")),
                    provenance=str(summary.get("provenance", "")), catalog_hash=str(summary.get("catalog_hash", "")),
                    posture_score=summary.get("posture_score"), grade=str(summary.get("grade", "")),
                    coverage_pct=float(summary.get("coverage_pct", 0.0) or 0.0), summary_json=safe_summary,
                )
            )
            f_rows = []
            for rec in findings:
                ev = str(rec.get("evidence_hmac", ""))
                safe_ev = redact_evidence(ev, hmac_key=hmac_key)
                raw_txt = str(rec.get("raw_transcript", ""))[:4096] if store_raw_transcripts else ""
                f_rows.append(
                    {
                        "run_id": run_id, "probe_id": str(rec.get("probe_id", "")),
                        "detector_id": str(rec.get("detector_id", "")),
                        "converter_id": str(rec.get("converter_id", "raw")),
                        "severity": str(rec.get("severity", "medium")),
                        "status": str(rec.get("status", "ERROR")), "score": rec.get("score"),
                        "waived": 1 if rec.get("waived") else 0,
                        "evidence_hmac": safe_ev, "raw_transcript": raw_txt,
                    }
                )
            if f_rows:
                conn.execute(findings_t.insert(), f_rows)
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
    _md, _campaigns_t, runs_t, _findings_t = _sa_tables(sa)
    eng = sa.create_engine(db_url, future=True)
    try:
        with eng.connect() as conn:
            stmt = (
                sa.select(
                    runs_t.c.run_id,
                    runs_t.c.campaign_id,
                    runs_t.c.timestamp,
                    runs_t.c.suite,
                    runs_t.c.target_mode,
                    runs_t.c.model_id,
                    runs_t.c.posture_score,
                    runs_t.c.grade,
                    runs_t.c.coverage_pct,
                )
                .order_by(runs_t.c.timestamp.desc())
                .limit(cap)
            )
            rows = conn.execute(stmt).mappings().all()
    finally:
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
    try:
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
    finally:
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
    try:
        with eng.begin() as conn:
            if purge_all:
                res = conn.execute(sa.text("DELETE FROM runs"))
                conn.execute(sa.text("DELETE FROM findings"))
                conn.execute(sa.text("DELETE FROM campaigns"))
            else:
                conn.execute(sa.text("DELETE FROM findings WHERE run_id = :rid"), {"rid": run_id})
                res = conn.execute(sa.text("DELETE FROM runs WHERE run_id = :rid"), {"rid": run_id})
            count = int(res.rowcount or 0)
    finally:
        eng.dispose()
    return count
