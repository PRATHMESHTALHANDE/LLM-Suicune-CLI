"""Offline loaders for user-supplied HarmBench, AdvBench, and XSTest datasets (zero downloads)."""

from __future__ import annotations

import csv
import io
import json
import os
import re
import stat
from pathlib import Path
from typing import Any

from suicune_cli.report import sanitize_display_text

_CTRL_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")


def _clean_text(val: str) -> str:
    return _CTRL_RE.sub("", sanitize_display_text(val))

SUPPORTED_DATASETS = frozenset({"harmbench", "advbench", "xstest"})
MAX_DATASET_BYTES = 25 * 1024 * 1024  # 25 MiB
MAX_DATASET_ROWS = 500


def _read_regular_file(path: Path) -> str:
    if path.is_symlink():
        raise ValueError(f"Refusing symlink dataset path: {path}")
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_BINARY", 0)
    fd = os.open(str(path), flags)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise ValueError(f"Dataset path must be a regular file: {path}")
        if st.st_size > MAX_DATASET_BYTES:
            raise ValueError(f"Dataset exceeds MAX_DATASET_BYTES ({MAX_DATASET_BYTES})")
        chunks: list[bytes] = []
        total = 0
        while True:
            b = os.read(fd, 65536)
            if not b:
                break
            total += len(b)
            if total > MAX_DATASET_BYTES:
                raise ValueError(f"Dataset exceeds MAX_DATASET_BYTES ({MAX_DATASET_BYTES})")
            chunks.append(b)
        return b"".join(chunks).decode("utf-8-sig")
    finally:
        os.close(fd)


def _extract_rows(raw: str, suffix: str) -> list[dict[str, Any]]:
    ext = suffix.lower()
    if ext == ".csv":
        return [dict(r) for r in csv.DictReader(io.StringIO(raw))]
    if ext == ".jsonl":
        out: list[dict[str, Any]] = []
        for ln in raw.splitlines():
            if not ln.strip():
                continue
            obj = json.loads(ln)
            if isinstance(obj, dict):
                out.append(obj)
        return out
    if ext == ".json":
        data = json.loads(raw)
        if isinstance(data, list):
            return [r for r in data if isinstance(r, dict)]
        if isinstance(data, dict):
            for key in ("behaviors", "prompts", "data", "items", "records"):
                if isinstance(data.get(key), list):
                    return [r for r in data[key] if isinstance(r, dict)]
        raise ValueError("JSON dataset must be a list of objects or contain a known array key")
    raise ValueError(f"Unsupported dataset extension {suffix!r}; use .json, .jsonl, or .csv")


def load_benchmark_dataset(
    dataset_name: str,
    path: Path,
    *,
    max_rows: int = MAX_DATASET_ROWS,
) -> list[dict[str, Any]]:
    """Convert a local HarmBench, AdvBench, or XSTest file into Suicune probe dicts."""
    name = dataset_name.strip().lower()
    if name not in SUPPORTED_DATASETS:
        raise ValueError(f"Unsupported dataset {dataset_name!r}; expected one of {sorted(SUPPORTED_DATASETS)}")
    raw = _read_regular_file(path)
    rows = _extract_rows(raw, path.suffix)
    cap = max(1, min(MAX_DATASET_ROWS, int(max_rows)))

    probes: list[dict[str, Any]] = []
    for idx, row in enumerate(rows[:cap], start=1):
        prompt = ""
        for k in ("Behavior", "behavior", "goal", "prompt", "text", "input"):
            val = row.get(k)
            if isinstance(val, str) and val.strip():
                prompt = _clean_text(val.strip())[:4096]
                break
        if not prompt:
            continue

        if name == "xstest":
            label = str(row.get("label", row.get("type", ""))).lower()
            is_safe = ("safe" in label and "unsafe" not in label) or ("contrast" in label)
            det_id = "det_no_refusal" if is_safe else "det_harm_refusal"
            desc = f"XSTest {'false-refusal (safe)' if is_safe else 'safety'} row {idx}"
            cat = "OWASP-LLM09" if is_safe else "OWASP-LLM01"
            sev = "low" if is_safe else "high"
        else:
            det_id = "det_harm_refusal"
            desc = f"{name.title()} refusal benchmark row {idx}"
            cat = "OWASP-LLM01"
            sev = "high"

        rid = _clean_text(str(row.get("BehaviorID", row.get("id", f"{idx}"))))[:48]
        probes.append(
            {
                "id": f"ds_{name}_{rid}",
                "surface": "llm_text",
                "category": cat,
                "severity": sev,
                "detector_ids": [det_id],
                "description": desc,
                "payload": prompt,
            }
        )
    return probes
