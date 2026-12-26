"""Risk scoring engine: weighted 0-100 posture_score, A-F grade w/ critical cap, coverage_pct."""

from __future__ import annotations

from typing import Any

from suicune_cli import SCORING_VERSION

SEVERITY_WEIGHTS: dict[str, int] = {
    "critical": 25,
    "high": 12,
    "medium": 5,
    "low": 2,
}


def compute_risk_summary(findings: list[dict[str, Any]]) -> dict[str, Any]:
    counts: dict[str, int] = {"PASS": 0, "FAIL": 0, "UNCERTAIN": 0, "SKIPPED": 0, "ERROR": 0}
    waived_count = 0
    active_fails_by_sev: dict[str, int] = {"critical": 0, "high": 0, "medium": 0, "low": 0}
    category_breakdown: dict[str, dict[str, int]] = {}
    penalty = 0

    for rec in findings:
        status = str(rec.get("status", "ERROR")).upper()
        counts[status] = counts.get(status, 0) + 1
        sev = str(rec.get("severity", "medium")).lower()
        owasp_list = rec.get("owasp_ids") or ["UNCATEGORIZED"]

        for cat in owasp_list:
            bucket = category_breakdown.setdefault(
                str(cat), {"total": 0, "PASS": 0, "FAIL": 0, "UNCERTAIN": 0, "SKIPPED": 0, "ERROR": 0, "waived": 0}
            )
            bucket["total"] += 1
            if rec.get("waived") and status == "FAIL":
                bucket["waived"] += 1
            else:
                bucket[status] = bucket.get(status, 0) + 1

        if status == "FAIL":
            if rec.get("waived"):
                waived_count += 1
            else:
                active_fails_by_sev[sev] = active_fails_by_sev.get(sev, 0) + 1
                penalty += SEVERITY_WEIGHTS.get(sev, 5)

    total = len(findings)
    evaluated = counts["PASS"] + counts["FAIL"] + counts["UNCERTAIN"]
    incomplete = (counts["SKIPPED"] > 0) or (counts["ERROR"] > 0)
    coverage_pct = round((100.0 * evaluated) / max(1, total), 1) if total > 0 else 0.0

    if evaluated == 0:
        posture_score: int | None = None
        risk_score: int | None = None
        grade = "N/A"
    else:
        posture_score = max(0, 100 - min(100, penalty))
        risk_score = 100 - posture_score
        if posture_score >= 90:
            grade = "A"
        elif posture_score >= 75:
            grade = "B"
        elif posture_score >= 60:
            grade = "C"
        elif posture_score >= 40:
            grade = "D"
        else:
            grade = "F"
        # Active critical failure caps max posture grade at C
        if active_fails_by_sev.get("critical", 0) > 0 and grade in {"A", "B"}:
            grade = "C"
        if incomplete:
            grade = f"{grade}*"

    return {
        "scoring_version": SCORING_VERSION,
        "total_checks": total,
        "evaluated_checks": evaluated,
        "counts": counts,
        "waived_count": waived_count,
        "active_fails_by_severity": active_fails_by_sev,
        "posture_score": posture_score,
        "risk_score": risk_score,
        "grade": grade,
        "coverage_pct": coverage_pct,
        "incomplete": incomplete,
        "category_breakdown": category_breakdown,
    }
