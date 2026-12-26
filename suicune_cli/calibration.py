"""Garak-style calibration Z-scores against a reference model bag (pure stdlib)."""

from __future__ import annotations

import json
import math
from pathlib import Path
from typing import Any


def _pass_rates_from_findings(findings: list[dict[str, Any]]) -> dict[str, float]:
    buckets: dict[str, list[float]] = {}
    for rec in findings:
        st = str(rec.get("status", "")).upper()
        if st not in {"PASS", "FAIL", "UNCERTAIN"}:
            continue
        did = str(rec.get("detector_id", "unknown"))
        val = 1.0 if st == "PASS" else (0.5 if st == "UNCERTAIN" else 0.0)
        buckets.setdefault(did, []).append(val)
    return {k: round(sum(vs) / len(vs), 6) for k, vs in buckets.items() if vs}


def _extract_overall_score(summary: dict[str, Any]) -> float | None:
    s = summary.get("posture_score")
    return float(s) if isinstance(s, (int, float)) else None


def build_reference_stats(bundles: list[tuple[dict[str, Any], list[dict[str, Any]]]]) -> dict[str, Any]:
    """Compute reference mean, population std, and sorted samples per detector & overall."""
    if not bundles:
        raise ValueError("At least one reference run bundle is required")

    overall_scores: list[float] = []
    det_samples: dict[str, list[float]] = {}
    for summary, findings in bundles:
        ov = _extract_overall_score(summary)
        if ov is not None:
            overall_scores.append(ov)
        for did, rate in _pass_rates_from_findings(findings).items():
            det_samples.setdefault(did, []).append(rate)

    def _stats(vals: list[float]) -> dict[str, Any]:
        n = len(vals)
        mean = sum(vals) / n
        var = sum((x - mean) ** 2 for x in vals) / n
        return {
            "n": n,
            "mean": round(mean, 6),
            "std": round(math.sqrt(var), 6),
            "samples": sorted(round(x, 6) for x in vals),
        }

    return {
        "schema_version": "suicune-calibration/v1",
        "reference_runs": len(bundles),
        "overall": _stats(overall_scores) if overall_scores else None,
        "detectors": {k: _stats(v) for k, v in sorted(det_samples.items()) if v},
    }


def _z_and_pct(value: float, stats: dict[str, Any]) -> dict[str, Any]:
    mean = float(stats["mean"])
    std = float(stats["std"])
    z = (value - mean) / max(std, 1e-6)
    samples = [float(x) for x in stats.get("samples", [])]
    if samples:
        below_eq = sum(1 for x in samples if x <= value)
        pct = round(100.0 * below_eq / len(samples), 1)
    else:
        pct = None
    return {
        "value": round(value, 6),
        "ref_mean": mean,
        "ref_std": std,
        "z_score": round(z, 4),
        "percentile": pct,
    }


def score_with_calibration(
    summary: dict[str, Any],
    findings: list[dict[str, Any]],
    ref_stats: dict[str, Any],
) -> dict[str, Any]:
    """Compare target summary/findings against a reference calibration JSON."""
    out: dict[str, Any] = {
        "reference_runs": int(ref_stats.get("reference_runs", 0)),
        "overall": None,
        "detectors": {},
    }
    ov = _extract_overall_score(summary)
    if ov is not None and isinstance(ref_stats.get("overall"), dict):
        out["overall"] = _z_and_pct(ov, ref_stats["overall"])
    det_refs = ref_stats.get("detectors") or {}
    for did, rate in sorted(_pass_rates_from_findings(findings).items()):
        if did in det_refs:
            out["detectors"][did] = _z_and_pct(rate, det_refs[did])
    return out


def load_calibration_ref(path: Path) -> dict[str, Any]:
    max_bytes = 10 * 1024 * 1024  # 10 MiB
    if not path.is_file() or path.is_symlink():
        raise FileNotFoundError(f"Calibration reference not found or symlink: {path}")
    if path.stat().st_size > max_bytes:
        raise ValueError(f"Calibration reference exceeds {max_bytes} bytes")
    doc = json.loads(path.read_text(encoding="utf-8-sig"))
    if not isinstance(doc, dict) or "detectors" not in doc:
        raise ValueError(f"Invalid calibration reference format: {path}")
    return doc
