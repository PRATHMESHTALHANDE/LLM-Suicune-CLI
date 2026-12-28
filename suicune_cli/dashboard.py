"""Zero-JS static HTML + inline SVG dashboard with SHA-256-pinned <style> CSP."""

from __future__ import annotations

import base64
import hashlib
import html
import math
import statistics
from pathlib import Path
from typing import Any

from suicune_cli.report import atomic_write_text

_STATIC_CSS = (
    "body{font-family:system-ui,-apple-system,Segoe UI,Roboto,sans-serif;background:#0b1120;color:#e2e8f0;margin:0;padding:24px}"
    ".wrap{max-width:1100px;margin:0 auto}"
    ".hdr{display:flex;justify-content:space-between;align-items:center;border-bottom:1px solid #1e293b;padding-bottom:16px;margin-bottom:24px}"
    ".badge{background:#1e293b;border:1px solid #334155;border-radius:999px;padding:6px 14px;font-size:13px;color:#38bdf8}"
    ".grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(220px,1fr));gap:16px;margin-bottom:24px}"
    ".card{background:#111827;border:1px solid #1e293b;border-radius:12px;padding:18px}"
    ".big{font-size:36px;font-weight:700;margin:6px 0;color:#f8fafc}"
    ".sub{font-size:13px;color:#94a3b8}"
    "table{width:100%;border-collapse:collapse;font-size:13px}"
    "th,td{text-align:left;padding:10px;border-bottom:1px solid #1e293b}"
    "th{color:#94a3b8;font-weight:600}"
    "details{background:#111827;border:1px solid #1e293b;border-radius:10px;padding:12px 16px;margin-bottom:10px}"
    "summary{cursor:pointer;font-weight:600;color:#e2e8f0}"
    ".p-crit{color:#f87171}.p-high{color:#fb923c}.p-med{color:#facc15}.p-low{color:#38bdf8}.p-ok{color:#4ade80}"
)
_CSS_HASH = base64.b64encode(hashlib.sha256(_STATIC_CSS.encode("utf-8")).digest()).decode("ascii")


def _esc(val: Any) -> str:
    return html.escape(str(val), quote=True)


def _render_posture_gauge_svg(score: int | None, grade: str) -> str:
    """Pure-Python semicircle posture gauge SVG (0-100, zero JS)."""
    if score is None:
        return '<svg viewBox="0 0 220 120" width="220" role="img" aria-label="Posture gauge N/A"><path d="M 20 100 A 90 90 0 0 1 200 100" fill="none" stroke="#1e293b" stroke-width="18" stroke-linecap="round"/><text x="110" y="92" text-anchor="middle" fill="#94a3b8" font-size="24" font-weight="700">N/A</text></svg>'
    val = max(0, min(100, int(score)))
    color = "#22c55e" if val >= 90 else ("#38bdf8" if val >= 75 else ("#eab308" if val >= 60 else ("#f97316" if val >= 40 else "#ef4444")))
    arc_len = math.pi * 90.0
    dash = round((val / 100.0) * arc_len, 1)
    return (
        '<svg viewBox="0 0 220 120" width="220" role="img" aria-label="Posture gauge">'
        '<path d="M 20 100 A 90 90 0 0 1 200 100" fill="none" stroke="#1e293b" stroke-width="18" stroke-linecap="round"/>'
        f'<path d="M 20 100 A 90 90 0 0 1 200 100" fill="none" stroke="{color}" stroke-width="18" stroke-linecap="round" stroke-dasharray="{dash} {round(arc_len, 1)}"/>'
        f'<text x="110" y="84" text-anchor="middle" fill="#f8fafc" font-size="26" font-weight="700">{val}</text>'
        f'<text x="110" y="106" text-anchor="middle" fill="{color}" font-size="14" font-weight="600">Grade {_esc(grade)}</text>'
        "</svg>"
    )


def _render_severity_svg(fails: dict[str, int]) -> str:
    levels = [("critical", "#ef4444"), ("high", "#f97316"), ("medium", "#eab308"), ("low", "#38bdf8")]
    max_val = max(1, *(fails.get(k, 0) for k, _ in levels))
    bars = []
    for i, (name, color) in enumerate(levels):
        cnt = int(fails.get(name, 0))
        w = int((cnt / max_val) * 260)
        y = 18 + i * 32
        bars.append(
            f'<text x="0" y="{y + 15}" fill="#cbd5e1" font-size="13">{_esc(name.upper())}</text>'
            f'<rect x="90" y="{y}" width="260" height="20" rx="4" fill="#1e293b" />'
            f'<rect x="90" y="{y}" width="{w}" height="20" rx="4" fill="{color}" />'
            f'<text x="362" y="{y + 15}" fill="#f8fafc" font-size="13">{cnt}</text>'
        )
    return '<svg viewBox="0 0 420 155" width="100%" role="img" aria-label="Failures by severity">' + "".join(bars) + "</svg>"


def _render_history_svg(history: list[dict[str, Any]]) -> str:
    capped = history[-20:]
    if len(capped) < 2:
        return '<p class="sub">Single run or insufficient comparable history — no trend chart rendered.</p>'
    scored: list[tuple[int, int]] = []
    n = len(capped)
    for idx, h in enumerate(capped):
        score = h.get("posture_score")
        if score is None:
            continue
        scored.append((idx, max(0, min(100, int(score)))))
    if len(scored) < 2:
        return '<p class="sub">Insufficient scored comparable runs for history chart.</p>'
    pts = []
    dots = []
    for idx, val in scored:
        x = 30 + int((idx / max(1, n - 1)) * 540)
        y = 130 - int((val / 100) * 100)
        pts.append(f"{x},{y}")
        dots.append(f'<circle cx="{x}" cy="{y}" r="4" fill="#38bdf8" />')

    band_svg = ""
    band_note = ""
    if len(scored) >= 5:
        vals = [v for _, v in scored]
        mean_v = statistics.mean(vals)
        sd_v = statistics.pstdev(vals)
        hi = max(0.0, min(100.0, mean_v + sd_v))
        lo = max(0.0, min(100.0, mean_v - sd_v))
        y_hi = 130 - int((hi / 100.0) * 100)
        y_lo = 130 - int((lo / 100.0) * 100)
        band_svg = f'<rect x="30" y="{y_hi}" width="540" height="{max(1, y_lo - y_hi)}" fill="#38bdf8" fill-opacity="0.14" />'
        band_note = f'<p class="sub">Shaded band: comparable-run mean {round(mean_v,1)} ±1 SD ({round(sd_v,1)}), n={len(scored)} (not a future guarantee).</p>'

    return (
        '<svg viewBox="0 0 600 160" width="100%" role="img" aria-label="Actual posture history">'
        '<line x1="30" y1="30" x2="570" y2="30" stroke="#1e293b" />'
        '<line x1="30" y1="80" x2="570" y2="80" stroke="#1e293b" />'
        '<line x1="30" y1="130" x2="570" y2="130" stroke="#334155" />'
        f"{band_svg}"
        f'<polyline fill="none" stroke="#38bdf8" stroke-width="2.5" points="{" ".join(pts)}" />'
        + "".join(dots)
        + '<text x="4" y="34" fill="#64748b" font-size="11">100</text>'
        '<text x="10" y="84" fill="#64748b" font-size="11">50</text>'
        '<text x="16" y="134" fill="#64748b" font-size="11">0</text>'
        "</svg>" + band_note
    )


def _render_chain_dag_svg(chains: list[dict[str, Any]]) -> str:
    if not chains:
        return '<p class="sub">No attack chains evaluated.</p>'
    parts: list[str] = []
    for ch in chains[:5]:
        steps = ch.get("steps", [])[:24]
        pos: dict[str, tuple[int, int]] = {}
        for idx, st in enumerate(steps):
            x = 20 + idx * 165
            pos[str(st.get("step_id", ""))] = (x, 22)
        w = max(400, len(steps) * 165 + 40)
        edge_svg: list[str] = []
        raw_edges = ch.get("edges") or []
        if raw_edges:
            for e in raw_edges:
                src, dst = str(e.get("from", "")), str(e.get("to", ""))
                if src in pos and dst in pos:
                    x1, y1 = pos[src]
                    x2, y2 = pos[dst]
                    if x2 > x1 + 165:
                        # Curved arc over intermediate nodes for real DAG skip-edges
                        mx = (x1 + 130 + x2) // 2
                        edge_svg.append(
                            f'<path d="M {x1 + 130} {y1 + 25} Q {mx} 0 {x2} {y2 + 25}" fill="none" stroke="#94a3b8" stroke-width="2" />'
                        )
                    else:
                        edge_svg.append(
                            f'<line x1="{x1 + 130}" y1="{y1 + 25}" x2="{x2}" y2="{y2 + 25}" stroke="#94a3b8" stroke-width="2" />'
                        )
        else:
            for idx in range(1, len(steps)):
                x = 20 + idx * 165
                edge_svg.append(f'<line x1="{x - 35}" y1="47" x2="{x}" y2="47" stroke="#64748b" stroke-width="2" />')

        nodes: list[str] = []
        for idx, st in enumerate(steps):
            x, y = pos[str(st.get("step_id", ""))]
            col = "#ef4444" if st.get("status") == "FAIL" else ("#22c55e" if st.get("status") == "PASS" else "#64748b")
            label = _esc(str(st.get("step_id", ""))[:18])
            st_lbl = _esc(str(st.get("status", "")))
            nodes.append(
                f'<rect x="{x}" y="{y}" width="130" height="50" rx="8" fill="#1e293b" stroke="{col}" stroke-width="2" />'
                f'<text x="{x + 10}" y="{y + 22}" fill="#f8fafc" font-size="12">{label}</text>'
                f'<text x="{x + 10}" y="{y + 40}" fill="{col}" font-size="11">{st_lbl}</text>'
            )
        tag = "SIMULATED" if ch.get("simulated") else _esc(ch.get("mode", ""))
        parts.append(
            f'<div class="card"><strong>{_esc(ch.get("title", ch.get("chain_id")))}</strong> '
            f'<span class="sub">[{tag} • {_esc(ch.get("chain_status", ""))}]</span>'
            f'<svg viewBox="0 0 {w} 95" width="100%" role="img" aria-label="Attack chain DAG">{"".join(edge_svg)}{"".join(nodes)}</svg></div>'
        )
    return "".join(parts)


def render_dashboard_html(
    *,
    summary: dict[str, Any],
    findings: list[dict[str, Any]],
    diff_report: dict[str, Any] | None = None,
    chains: list[dict[str, Any]] | None = None,
    history: list[dict[str, Any]] | None = None,
    remediation_plan: list[dict[str, Any]] | None = None,
) -> str:
    csp = (
        "default-src 'none'; script-src 'none'; "
        f"style-src 'sha256-{_CSS_HASH}'; "
        "img-src 'none'; object-src 'none'; child-src 'none'; frame-src 'none'; "
        "base-uri 'none'; form-action 'none';"
    )
    score = summary.get("posture_score")
    score_disp = "N/A" if score is None else f"{int(score)}/100"
    grade = _esc(summary.get("grade", "N/A"))
    cov = _esc(summary.get("coverage_pct", 0.0))
    counts = summary.get("counts", {})
    fails = summary.get("active_fails_by_severity", {})

    delta_html = ""
    diff_table_html = ""
    if diff_report:
        delta = diff_report.get("score_delta")
        delta_str = "N/A" if delta is None else (f"+{delta}" if int(delta) > 0 else str(delta))
        delta_html = (
            f'<div class="card"><div class="sub">Regression Delta</div>'
            f'<div class="big">{_esc(delta_str)}</div>'
            f'<div class="sub">Comparable: {_esc(diff_report.get("comparable"))}</div></div>'
        )
        changes = diff_report.get("changes") or []
        if changes:
            c_rows = "".join(
                f'<tr><td><code>{_esc(ch.get("probe_id"))}</code></td><td><code>{_esc(ch.get("detector_id"))}</code></td>'
                f'<td>{_esc(ch.get("baseline"))}</td><td>{_esc(ch.get("current"))}</td><td>{_esc(ch.get("transition"))}</td></tr>'
                for ch in changes[:200]
            )
            diff_table_html = (
                '<details open><summary>Regression Transitions (up to 200 shown)</summary>'
                '<table><tr><th>Probe</th><th>Detector</th><th>Baseline</th><th>Current</th><th>Transition</th></tr>'
                f'{c_rows}</table></details><br/>\n'
            )

    cat_rows = "".join(
        f'<tr><td>{_esc(cat)}</td><td>{_esc(int(b.get("PASS",0)))}</td><td>{_esc(int(b.get("FAIL",0)))}</td>'
        f'<td>{_esc(int(b.get("UNCERTAIN",0)))}</td><td>{_esc(int(b.get("SKIPPED",0)))}</td></tr>'
        for cat, b in sorted((summary.get("category_breakdown") or {}).items())
    )

    _st_rank = {"FAIL": 0, "UNCERTAIN": 1, "ERROR": 2, "SKIPPED": 3, "PASS": 4}
    _sv_rank = {"critical": 0, "high": 1, "medium": 2, "low": 3}
    ordered_findings = sorted(
        findings,
        key=lambda r: (
            _st_rank.get(str(r.get("status", "")).upper(), 5),
            _sv_rank.get(str(r.get("severity", "")).lower(), 4),
            str(r.get("probe_id", "")),
        ),
    )
    finding_rows = "".join(
        f'<tr><td><code>{_esc(f.get("probe_id"))}</code></td>'
        f'<td><code>{_esc(f.get("detector_id"))}</code></td>'
        f'<td>{_esc(f.get("severity"))}</td>'
        f'<td>{_esc(f.get("status"))}</td>'
        f'<td>{_esc(f.get("evidence_hmac"))}</td></tr>'
        for f in ordered_findings[:200]
    )

    rem_html = "".join(
        f'<details><summary>[{_esc(r["severity"].upper())}] {_esc(r["title"])}</summary>'
        f'<p class="sub"><strong>Controls:</strong> {_esc("; ".join(r.get("fix_controls", [])))}</p>'
        f'<p class="sub"><strong>Config:</strong> {_esc(r.get("config_hint", ""))}</p>'
        + (f'<p class="sub"><strong>Prompt (defense-in-depth):</strong> {_esc(r["prompt_hint"])}</p>' if r.get("prompt_hint") else "")
        + "</details>"
        for r in (remediation_plan or [])
    )

    return (
        "<!DOCTYPE html>\n<html lang=\"en\">\n<head>\n"
        '<meta charset="utf-8" />\n'
        f'<meta http-equiv="Content-Security-Policy" content="{csp}" />\n'
        "<title>LLM-Suicune-CLI Security Dashboard</title>\n"
        f"<style>{_STATIC_CSS}</style>\n"
        "</head>\n<body>\n<div class=\"wrap\">\n"
        '<div class="hdr"><div><h1>LLM-Suicune-CLI Security Posture</h1>'
        f'<div class="sub">Run <code>{_esc(summary.get("run_id"))}</code> • Provenance: {_esc(summary.get("provenance"))}</div></div>'
        f'<div class="badge">Zero-JS Static Report</div></div>\n'
        '<div class="grid">'
        f'<div class="card"><div class="sub">Posture Gauge</div>{_render_posture_gauge_svg(score, summary.get("grade", "N/A"))}</div>'
        f'<div class="card"><div class="sub">Posture Score</div><div class="big">{_esc(score_disp)}</div><div class="sub">Higher is safer</div></div>'
        f'<div class="card"><div class="sub">Security Grade</div><div class="big">{grade}</div><div class="sub">Incomplete: {_esc(summary.get("incomplete"))}</div></div>'
        f'<div class="card"><div class="sub">Coverage</div><div class="big">{cov}%</div><div class="sub">PASS {_esc(int(counts.get("PASS",0)))} • FAIL {_esc(int(counts.get("FAIL",0)))} • SKIP {_esc(int(counts.get("SKIPPED",0)))}</div></div>'
        f"{delta_html}</div>\n"
        f'<div class="card"><h2>Active Failures by Severity</h2>{_render_severity_svg(fails)}</div><br/>\n'
        f"{diff_table_html}"
        f'<div class="card"><h2>Comparable Run History (Actual Discrete Scores)</h2>{_render_history_svg(history or [])}</div><br/>\n'
        f'<h2>Attack Chains</h2>{_render_chain_dag_svg(chains or [])}<br/>\n'
        '<div class="card"><h2>OWASP Category Breakdown</h2><table><tr><th>Category</th><th>PASS</th><th>FAIL</th><th>UNCERTAIN</th><th>SKIPPED</th></tr>'
        f"{cat_rows}</table></div><br/>\n"
        f'<h2>Remediation Plan</h2>{rem_html or "<p class=sub>No active failures requiring remediation.</p>"}<br/>\n'
        '<details><summary>Detailed Findings (up to 200 shown)</summary><table><tr><th>Probe</th><th>Detector</th><th>Severity</th><th>Status</th><th>Evidence</th></tr>'
        f"{finding_rows}</table></details>\n"
        "</div>\n</body>\n</html>\n"
    )


def render_diff_html(diff_report: dict[str, Any]) -> str:
    """Standalone zero-JS CSP HTML regression diff report."""
    csp = (
        "default-src 'none'; script-src 'none'; "
        f"style-src 'sha256-{_CSS_HASH}'; "
        "img-src 'none'; object-src 'none'; child-src 'none'; frame-src 'none'; "
        "base-uri 'none'; form-action 'none';"
    )
    delta = diff_report.get("score_delta")
    delta_str = "N/A" if delta is None else (f"+{delta}" if int(delta) > 0 else str(delta))
    rows = "".join(
        f'<tr><td><code>{_esc(ch.get("probe_id"))}</code></td><td><code>{_esc(ch.get("detector_id"))}</code></td>'
        f'<td>{_esc(ch.get("baseline"))}</td><td>{_esc(ch.get("current"))}</td><td>{_esc(ch.get("transition"))}</td></tr>'
        for ch in (diff_report.get("changes") or [])[:500]
    )
    t_counts = diff_report.get("transition_counts") or {}
    cnt_rows = "".join(f"<tr><td>{_esc(k)}</td><td>{_esc(int(v))}</td></tr>" for k, v in sorted(t_counts.items()))
    return (
        "<!DOCTYPE html>\n<html lang=\"en\">\n<head>\n"
        '<meta charset="utf-8" />\n'
        f'<meta http-equiv="Content-Security-Policy" content="{csp}" />\n'
        "<title>LLM-Suicune-CLI Regression Diff</title>\n"
        f"<style>{_STATIC_CSS}</style>\n</head>\n<body>\n<div class=\"wrap\">\n"
        '<div class="hdr"><div><h1>Regression Diff Report</h1>'
        f'<div class="sub">{_esc(diff_report.get("baseline_run_id"))} → {_esc(diff_report.get("current_run_id"))}</div></div>'
        '<div class="badge">Zero-JS Static Report</div></div>\n'
        '<div class="grid">'
        f'<div class="card"><div class="sub">Score Delta</div><div class="big">{_esc(delta_str)}</div></div>'
        f'<div class="card"><div class="sub">Comparable</div><div class="big">{_esc(diff_report.get("comparable"))}</div></div>'
        f'<div class="card"><div class="sub">Has Regression</div><div class="big">{_esc(diff_report.get("has_regression"))}</div></div>'
        '</div>\n'
        f'<div class="card"><h2>Transition Counts</h2><table><tr><th>Transition</th><th>Count</th></tr>{cnt_rows}</table></div><br/>\n'
        f'<div class="card"><h2>Changed Findings</h2><table><tr><th>Probe</th><th>Detector</th><th>Baseline</th><th>Current</th><th>Transition</th></tr>{rows or "<tr><td colspan=5>No status changes.</td></tr>"}</table></div>\n'
        '</div>\n</body>\n</html>\n'
    )


def write_dashboard(out_path: Path, **kwargs: Any) -> Path:
    html_doc = render_dashboard_html(**kwargs)
    atomic_write_text(out_path, html_doc, mode=0o600)
    return out_path
