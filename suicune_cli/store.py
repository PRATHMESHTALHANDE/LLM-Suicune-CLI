"""Atomic immutable redacted JSON/JSONL run-snapshot store (replaces SQLite secret sink)."""

from __future__ import annotations

import datetime as dt
import json
import os
import platform
from pathlib import Path
from typing import Any

from suicune_cli.report import atomic_write_text


def default_history_dir() -> Path:
    if platform.system() == "Windows":
        base = os.environ.get("LOCALAPPDATA") or str(Path.home() / "AppData" / "Local")
        return Path(base) / "suicune" / "runs"
    xdg = os.environ.get("XDG_DATA_HOME") or str(Path.home() / ".local" / "share")
    return Path(xdg) / "suicune" / "runs"


def save_run_snapshot(history_dir: Path, summary: dict[str, Any], findings: list[dict[str, Any]]) -> Path:
    """Persist one redacted immutable run snapshot atomically."""
    run_id = str(summary["run_id"])
    ts = str(summary.get("timestamp", dt.datetime.now(dt.timezone.utc).isoformat()))
    safe_ts = ts.replace(":", "").replace("-", "").replace(".", "").replace("+0000", "Z")
    fname = f"{safe_ts}_{run_id}.json"
    snap_path = history_dir / fname
    payload = {"summary": summary, "findings": findings}
    atomic_write_text(snap_path, json.dumps(payload, indent=2, sort_keys=True) + "\n", mode=0o600)
    return snap_path


def load_snapshots(history_dir: Path) -> list[dict[str, Any]]:
    """Build disposable in-memory index from redacted run snapshots."""
    if not history_dir.is_dir():
        return []
    out: list[dict[str, Any]] = []
    for fp in sorted(history_dir.glob("*.json")):
        if fp.is_symlink() or not fp.is_file():
            continue
        try:
            doc = json.loads(fp.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            continue
        if isinstance(doc, dict) and isinstance(doc.get("summary"), dict):
            doc["_path"] = str(fp)
            out.append(doc)
    out.sort(key=lambda d: str(d["summary"].get("timestamp", "")))
    return out


def purge_snapshots(
    history_dir: Path,
    *,
    purge_all: bool = False,
    run_id: str | None = None,
    before_iso: str | None = None,
) -> int:
    if not history_dir.is_dir():
        return 0
    removed = 0
    cutoff = dt.datetime.fromisoformat(before_iso) if before_iso else None
    for snap in load_snapshots(history_dir):
        s = snap["summary"]
        match = False
        if purge_all:
            match = True
        elif run_id and s.get("run_id") == run_id:
            match = True
        elif cutoff is not None:
            try:
                ts = dt.datetime.fromisoformat(str(s.get("timestamp", "")))
                if ts < cutoff:
                    match = True
            except ValueError:
                pass
        if match:
            Path(snap["_path"]).unlink(missing_ok=True)
            removed += 1
    return removed
