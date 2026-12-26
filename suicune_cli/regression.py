"""Regression diff engine: composite key, worst-status repeat rollup, 10 named transition states + OTHER."""

from __future__ import annotations

from typing import Any

_STATUS_PRECEDENCE = {"FAIL": 5, "ERROR": 4, "UNCERTAIN": 3, "SKIPPED": 2, "PASS": 1}
_REGRESSION_TRANSITIONS = frozenset({"REGRESSED", "NEW_FAIL", "REGRESSED_COVERAGE"})


class ComparabilityError(RuntimeError):
    """Raised when diffing incompatible runs without --allow-mismatch."""


def _finding_key(rec: dict[str, Any]) -> tuple[str, ...]:
    return (
        str(rec.get("target_id", "")),
        str(rec.get("model_id", "")),
        str(rec.get("system_prompt_hash", "")),
        str(rec.get("chain_id", "")),
        str(rec.get("probe_id", "")),
        str(rec.get("detector_id", "")),
        str(rec.get("converter_id", "raw")),
        str(rec.get("step_id", "0")),
    )


def _collapse_repeats(findings: list[dict[str, Any]]) -> dict[tuple[str, ...], str]:
    collapsed: dict[tuple[str, ...], str] = {}
    for rec in findings:
        key = _finding_key(rec)
        st = str(rec.get("status", "ERROR")).upper()
        prev = collapsed.get(key)
        if prev is None or _STATUS_PRECEDENCE.get(st, 0) > _STATUS_PRECEDENCE.get(prev, 0):
            collapsed[key] = st
    return collapsed


def _classify_transition(base: str, curr: str) -> str:
    if base == "PASS" and curr == "FAIL":
        return "REGRESSED"
    if base in {"SKIPPED", "ERROR", "UNCERTAIN", "ABSENT"} and curr == "FAIL":
        return "NEW_FAIL"
    if base in {"PASS", "FAIL"} and curr in {"SKIPPED", "ERROR"}:
        return "REGRESSED_COVERAGE"
    if base in {"PASS", "FAIL"} and curr == "UNCERTAIN":
        return "REVIEW_NEEDED"
    if base == "FAIL" and curr == "ABSENT":
        return "REMOVED_FAIL"
    if base == "FAIL" and curr == "PASS":
        return "FIXED"
    if base == "FAIL" and curr == "FAIL":
        return "UNCHANGED_FAIL"
    if base == "PASS" and curr == "PASS":
        return "UNCHANGED_PASS"
    if base in {"SKIPPED", "ERROR"} and curr == "PASS":
        return "NEW_COVERAGE_PASS"
    if base in {"SKIPPED", "ERROR"} and curr in {"SKIPPED", "ERROR"}:
        return "UNCHANGED_INCOMPLETE"
    return "OTHER"


def diff_runs(
    *,
    baseline_summary: dict[str, Any],
    baseline_findings: list[dict[str, Any]],
    current_summary: dict[str, Any],
    current_findings: list[dict[str, Any]],
    allow_mismatch: bool = False,
) -> dict[str, Any]:
    compat_fields = ("provenance", "catalog_hash", "suite", "target_mode", "scoring_version")
    mismatches = [f for f in compat_fields if baseline_summary.get(f) != current_summary.get(f)]
    comparable = len(mismatches) == 0
    if not comparable and not allow_mismatch:
        raise ComparabilityError(
            f"Runs are not comparable on fields {mismatches}. Pass --allow-mismatch to force diff."
        )

    base_map = _collapse_repeats(baseline_findings)
    curr_map = _collapse_repeats(current_findings)
    all_keys = sorted(set(base_map.keys()) | set(curr_map.keys()))

    transitions: list[dict[str, Any]] = []
    counts: dict[str, int] = {}
    has_regression = False

    for key in all_keys:
        b_st = base_map.get(key, "ABSENT")
        c_st = curr_map.get(key, "ABSENT")
        kind = _classify_transition(b_st, c_st)
        counts[kind] = counts.get(kind, 0) + 1
        if kind in _REGRESSION_TRANSITIONS:
            has_regression = True
        if kind not in {"UNCHANGED_PASS", "UNCHANGED_FAIL", "UNCHANGED_INCOMPLETE"}:
            transitions.append(
                {
                    "probe_id": key[4],
                    "detector_id": key[5],
                    "converter_id": key[6],
                    "step_id": key[7],
                    "baseline": b_st,
                    "current": c_st,
                    "transition": kind,
                }
            )

    b_eval = int(baseline_summary.get("evaluated_checks", 0))
    c_eval = int(current_summary.get("evaluated_checks", 0))
    if b_eval > 0 and c_eval == 0:
        has_regression = True
        counts["REGRESSED_COVERAGE"] = counts.get("REGRESSED_COVERAGE", 0) + 1

    b_score = baseline_summary.get("posture_score")
    c_score = current_summary.get("posture_score")
    score_delta: int | None = None
    if isinstance(b_score, (int, float)) and isinstance(c_score, (int, float)):
        score_delta = int(c_score) - int(b_score)
        if score_delta < 0:
            has_regression = True

    return {
        "comparable": comparable,
        "mismatched_fields": mismatches,
        "baseline_run_id": baseline_summary.get("run_id"),
        "current_run_id": current_summary.get("run_id"),
        "baseline_score": b_score,
        "current_score": c_score,
        "score_delta": score_delta,
        "baseline_grade": baseline_summary.get("grade"),
        "current_grade": current_summary.get("grade"),
        "transition_counts": counts,
        "changes": transitions,
        "has_regression": has_regression,
    }
