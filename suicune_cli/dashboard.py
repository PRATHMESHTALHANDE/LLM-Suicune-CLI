"""Zero-JS static HTML + inline SVG glassmorphic Bento dashboard (SHA-256-pinned CSP)."""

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
    ":root{"
    "--bg:#050a14;"
    "--orb1:rgba(34,211,238,.28);--orb2:rgba(59,130,246,.26);--orb3:rgba(139,92,246,.24);"
    "--glass:rgba(17,25,40,.52);--glass-strong:rgba(17,25,40,.82);"
    "--border:rgba(255,255,255,.11);--spec:rgba(255,255,255,.18);"
    "--shadow:0 8px 32px rgba(2,6,23,.45);"
    "--fg:#f8fafc;--muted:#94a3b8;--accent:#38bdf8;"
    "--accent-bg:rgba(56,189,248,.14);--accent-bd:rgba(56,189,248,.32);"
    "--track:rgba(255,255,255,.10);--grid:rgba(255,255,255,.08);--axis:rgba(255,255,255,.22);"
    "--node-bg:rgba(15,23,42,.75);--edge:rgba(148,163,184,.55);--band:rgba(56,189,248,.15);"
    "--row-bd:rgba(255,255,255,.08);--code-bg:rgba(255,255,255,.08);"
    "--crit:#fb7185;--high:#fb923c;--med:#facc15;--low:#38bdf8;--ok:#34d399;--neutral:#64748b;"
    "--emb1:#2dd4bf;--emb2:#38bdf8;--emb3:#818cf8"
    "}"
    "@media(prefers-color-scheme:light){:root{"
    "--bg:#eef5fc;"
    "--orb1:rgba(45,212,191,.36);--orb2:rgba(56,189,248,.32);--orb3:rgba(129,140,248,.26);"
    "--glass:rgba(255,255,255,.60);--glass-strong:rgba(255,255,255,.88);"
    "--border:rgba(15,23,42,.08);--spec:rgba(255,255,255,.92);"
    "--shadow:0 8px 28px rgba(15,23,42,.07);"
    "--fg:#0f172a;--muted:#475569;--accent:#0284c7;"
    "--accent-bg:rgba(2,132,199,.10);--accent-bd:rgba(2,132,199,.25);"
    "--track:rgba(15,23,42,.09);--grid:rgba(15,23,42,.07);--axis:rgba(15,23,42,.20);"
    "--node-bg:rgba(255,255,255,.86);--edge:rgba(71,85,105,.50);--band:rgba(2,132,199,.12);"
    "--row-bd:rgba(15,23,42,.07);--code-bg:rgba(15,23,42,.06);"
    "--crit:#e11d48;--high:#ea580c;--med:#ca8a04;--low:#0284c7;--ok:#059669;--neutral:#64748b;"
    "--emb1:#0d9488;--emb2:#0284c7;--emb3:#4f46e5"
    "}}"
    "*{box-sizing:border-box}"
    "body{font-family:-apple-system,BlinkMacSystemFont,'SF Pro Display','Segoe UI',Roboto,system-ui,sans-serif;"
    "background-color:var(--bg);"
    "background-image:radial-gradient(520px 380px at 12% 8%,var(--orb1),transparent 62%),"
    "radial-gradient(580px 420px at 88% 12%,var(--orb2),transparent 62%),"
    "radial-gradient(640px 480px at 50% 92%,var(--orb3),transparent 68%);"
    "background-attachment:fixed;color:var(--fg);margin:0;padding:24px 18px;line-height:1.45;min-height:100vh;"
    "font-variant-numeric:tabular-nums}"
    ".wrap{max-width:1080px;margin:0 auto}"
    ".hdr{display:flex;justify-content:space-between;align-items:center;gap:14px;flex-wrap:wrap;"
    "background:var(--glass);backdrop-filter:blur(22px) saturate(180%);-webkit-backdrop-filter:blur(22px) saturate(180%);"
    "border:1px solid var(--border);box-shadow:var(--shadow),inset 0 1px 0 var(--spec);"
    "border-radius:18px;padding:14px 20px;margin-bottom:16px}"
    ".brand{display:flex;align-items:center;gap:12px}"
    ".brand h1{margin:0;font-size:17px;font-weight:650;letter-spacing:-.02em;color:var(--fg)}"
    ".emblem{width:34px;height:34px;flex:0 0 34px;display:block}"
    ".emb-a{fill:var(--emb1)}.emb-b{fill:var(--emb2)}.emb-c{fill:var(--emb3)}"
    ".badge{background:var(--accent-bg);border:1px solid var(--accent-bd);border-radius:999px;"
    "padding:4px 12px;font-size:11px;font-weight:600;color:var(--accent);letter-spacing:.02em}"
    ".grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(200px,1fr));gap:14px;margin-bottom:14px}"
    ".grid2{display:grid;grid-template-columns:repeat(auto-fit,minmax(320px,1fr));gap:14px;margin-bottom:14px}"
    ".card{background:var(--glass);backdrop-filter:blur(22px) saturate(180%);-webkit-backdrop-filter:blur(22px) saturate(180%);"
    "border:1px solid var(--border);box-shadow:var(--shadow),inset 0 1px 0 var(--spec);"
    "border-radius:18px;padding:16px 18px;margin-bottom:14px}"
    ".grid .card,.grid2 .card{margin-bottom:0}"
    ".card h2,h2{font-size:13px;font-weight:650;text-transform:uppercase;letter-spacing:.05em;margin:0 0 12px;color:var(--muted)}"
    ".big{font-size:30px;font-weight:700;margin:4px 0;color:var(--fg);letter-spacing:-.03em}"
    ".sub{font-size:12px;color:var(--muted)}"
    ".gauge-svg{width:150px;height:auto;display:block;margin:2px auto 0}"
    ".sev-list{display:flex;flex-direction:column;gap:11px;margin-top:6px}"
    ".sev-row{display:grid;grid-template-columns:72px 1fr 28px;align-items:center;gap:10px;font-size:12px}"
    ".sev-lbl{font-weight:600;color:var(--muted);letter-spacing:.03em;font-size:11px}"
    ".sev-track{width:100%;height:8px;border-radius:999px;background:var(--track);overflow:hidden}"
    ".sev-fill{height:100%;border-radius:999px}"
    ".sev-svg{width:100%;max-width:440px;height:auto;display:block}"
    ".sev-cnt{text-align:right;font-weight:650;color:var(--fg)}"
    "code{background:var(--code-bg);padding:2px 6px;border-radius:6px;font-size:11.5px}"
    "table{width:100%;border-collapse:collapse;font-size:12.5px}"
    "th,td{text-align:left;padding:9px 8px;border-bottom:1px solid var(--row-bd);vertical-align:top}"
    "th{color:var(--muted);font-weight:600;font-size:11px;text-transform:uppercase;letter-spacing:.04em}"
    "details{background:var(--glass);backdrop-filter:blur(20px) saturate(170%);-webkit-backdrop-filter:blur(20px) saturate(170%);"
    "border:1px solid var(--border);box-shadow:var(--shadow),inset 0 1px 0 var(--spec);"
    "border-radius:14px;padding:11px 16px;margin-bottom:10px}"
    "summary{cursor:pointer;font-weight:600;font-size:13px;color:var(--fg)}"
    ".p-crit{color:var(--crit)}.p-high{color:var(--high)}.p-med{color:var(--med)}.p-low{color:var(--low)}.p-ok{color:var(--ok)}"
    ".svg-track{fill:none;stroke:var(--track)}"
    ".svg-bar-track{fill:var(--track)}"
    ".svg-grid{stroke:var(--grid)}"
    ".svg-axis{stroke:var(--axis)}"
    ".svg-text{fill:var(--fg)}"
    ".svg-muted{fill:var(--muted)}"
    ".svg-line{fill:none;stroke:var(--accent);stroke-width:2.5}"
    ".svg-dot{fill:var(--accent)}"
    ".svg-band{fill:var(--band)}"
    ".svg-edge{fill:none;stroke:var(--edge);stroke-width:2}"
    ".svg-node{fill:var(--node-bg);stroke-width:2}"
    ".st-pass{stroke:var(--ok)}.st-pass-t{fill:var(--ok)}"
    ".st-fail{stroke:var(--crit)}.st-fail-t{fill:var(--crit)}"
    ".st-neu{stroke:var(--neutral)}.st-neu-t{fill:var(--neutral)}"
    ".sev-critical{fill:var(--crit);background:var(--crit)}"
    ".sev-high{fill:var(--high);background:var(--high)}"
    ".sev-medium{fill:var(--med);background:var(--med)}"
    ".sev-low{fill:var(--low);background:var(--low)}"
    ".g-green{stroke:var(--ok)}.g-green-t{fill:var(--ok)}"
    ".g-blue{stroke:var(--low)}.g-blue-t{fill:var(--low)}"
    ".g-yellow{stroke:var(--med)}.g-yellow-t{fill:var(--med)}"
    ".g-orange{stroke:var(--high)}.g-orange-t{fill:var(--high)}"
    ".g-red{stroke:var(--crit)}.g-red-t{fill:var(--crit)}"
    ".tbl-scroll{overflow-x:auto}"
    "@media(prefers-reduced-transparency:reduce){.hdr,.card,details{background:var(--glass-strong);backdrop-filter:none;-webkit-backdrop-filter:none}}"
    "@media print{body{background:#fff;color:#000;padding:0}.hdr,.card,details{background:#fff;box-shadow:none;border-color:#cbd5e1;backdrop-filter:none;-webkit-backdrop-filter:none}.sub,.svg-muted{color:#334155;fill:#334155}.big,.svg-text{color:#000;fill:#000}}"
)
_CSS_HASH = base64.b64encode(hashlib.sha256(_STATIC_CSS.encode("utf-8")).digest()).decode("ascii")

# Original compact geometric crystalline prism inline SVG emblem (zero external refs)
_EMBLEM_SVG = (
    '<svg class="emblem" viewBox="0 0 64 64" role="img" aria-label="LLM-Suicune-CLI emblem">'
    '<polygon class="emb-c" points="18,8 28,22 14,26"/>'
    '<polygon class="emb-c" points="46,8 36,22 50,26"/>'
    '<polygon class="emb-b" points="32,12 14,26 32,42 50,26"/>'
    '<polygon class="emb-a" points="14,26 24,48 32,42"/>'
    '<polygon class="emb-a" points="50,26 40,48 32,42"/>'
    '<polygon class="emb-c" points="24,48 32,58 40,48 32,42"/>'
    '<polygon class="emb-a" points="32,18 26,28 32,34 38,28"/>'
    "</svg>"
)


def _esc(val: Any) -> str:
    return html.escape(str(val), quote=True)


def _render_posture_gauge_svg(score: int | None, grade: str) -> str:
    """Pure-Python semicircle posture gauge SVG (0-100, zero JS, theme-aware CSS classes)."""
    if score is None:
        return (
            '<svg class="gauge-svg" viewBox="0 0 220 120" role="img" aria-label="Posture gauge N/A">'
            '<path class="svg-track" d="M 20 100 A 90 90 0 0 1 200 100" stroke-width="14" stroke-linecap="round"/>'
            '<text class="svg-muted" x="110" y="90" text-anchor="middle" font-size="22" font-weight="700">N/A</text>'
            "</svg>"
        )
    val = max(0, min(100, int(score)))
    cls = "g-green" if val >= 90 else ("g-blue" if val >= 75 else ("g-yellow" if val >= 60 else ("g-orange" if val >= 40 else "g-red")))
    arc_len = math.pi * 90.0
    dash = round((val / 100.0) * arc_len, 1)
    return (
        '<svg class="gauge-svg" viewBox="0 0 220 120" role="img" aria-label="Posture gauge">'
        '<path class="svg-track" d="M 20 100 A 90 90 0 0 1 200 100" stroke-width="14" stroke-linecap="round"/>'
        f'<path class="svg-track {cls}" d="M 20 100 A 90 90 0 0 1 200 100" stroke-width="14" stroke-linecap="round" stroke-dasharray="{dash} {round(arc_len, 1)}"/>'
        f'<text class="svg-text" x="110" y="84" text-anchor="middle" font-size="28" font-weight="700">{val}</text>'
        f'<text class="{cls}-t" x="110" y="106" text-anchor="middle" font-size="13" font-weight="600">Grade {_esc(grade)}</text>'
        "</svg>"
    )


def _render_severity_svg(fails: dict[str, int]) -> str:
    """Compact sleek severity bars (bounded width, zero stretched cartoon bars)."""
    levels = [("critical", "sev-critical"), ("high", "sev-high"), ("medium", "sev-medium"), ("low", "sev-low")]
    max_val = max(1, *(fails.get(k, 0) for k, _ in levels))
    bars = []
    for i, (name, cls) in enumerate(levels):
        cnt = int(fails.get(name, 0))
        w = int((cnt / max_val) * 260)
        y = 14 + i * 28
        bars.append(
            f'<text class="svg-muted" x="0" y="{y + 10}" font-size="11" font-weight="600">{_esc(name.upper())}</text>'
            f'<rect class="svg-bar-track" x="86" y="{y + 2}" width="260" height="8" rx="4" />'
            f'<rect class="{cls}" x="86" y="{y + 2}" width="{w}" height="8" rx="4" />'
            f'<text class="svg-text" x="362" y="{y + 10}" font-size="12" font-weight="600">{cnt}</text>'
        )
    return '<svg class="sev-svg" viewBox="0 0 400 124" role="img" aria-label="Failures by severity">' + "".join(bars) + "</svg>"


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
        dots.append(f'<circle class="svg-dot" cx="{x}" cy="{y}" r="4.5" />')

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
        band_svg = f'<rect class="svg-band" x="30" y="{y_hi}" width="540" height="{max(1, y_lo - y_hi)}" />'
        band_note = f'<p class="sub">Shaded band: comparable-run mean {round(mean_v,1)} ±1 SD ({round(sd_v,1)}), n={len(scored)} (not a future guarantee).</p>'

    return (
        '<svg viewBox="0 0 600 160" width="100%" role="img" aria-label="Actual posture history">'
        '<line class="svg-grid" x1="30" y1="30" x2="570" y2="30" />'
        '<line class="svg-grid" x1="30" y1="80" x2="570" y2="80" />'
        '<line class="svg-axis" x1="30" y1="130" x2="570" y2="130" />'
        f"{band_svg}"
        f'<polyline class="svg-line" points="{" ".join(pts)}" />'
        + "".join(dots)
        + '<text class="svg-muted" x="4" y="34" font-size="11">100</text>'
        '<text class="svg-muted" x="10" y="84" font-size="11">50</text>'
        '<text class="svg-muted" x="16" y="134" font-size="11">0</text>'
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
                        mx = (x1 + 130 + x2) // 2
                        edge_svg.append(f'<path d="M {x1 + 130} {y1 + 25} Q {mx} 0 {x2} {y2 + 25}" class="svg-edge" />')
                    else:
                        edge_svg.append(f'<line class="svg-edge" x1="{x1 + 130}" y1="{y1 + 25}" x2="{x2}" y2="{y2 + 25}" />')
        else:
            for idx in range(1, len(steps)):
                x = 20 + idx * 165
                edge_svg.append(f'<line class="svg-edge" x1="{x - 35}" y1="47" x2="{x}" y2="47" />')

        nodes: list[str] = []
        for idx, st in enumerate(steps):
            x, y = pos[str(st.get("step_id", ""))]
            st_val = str(st.get("status", ""))
            st_cls = "st-fail" if st_val == "FAIL" else ("st-pass" if st_val == "PASS" else "st-neu")
            label = _esc(str(st.get("step_id", ""))[:18])
            st_lbl = _esc(st_val)
            nodes.append(
                f'<rect class="svg-node {st_cls}" x="{x}" y="{y}" width="130" height="50" rx="12" />'
                f'<text class="svg-text" x="{x + 10}" y="{y + 22}" font-size="12">{label}</text>'
                f'<text class="{st_cls}-t" x="{x + 10}" y="{y + 40}" font-size="11" font-weight="600">{st_lbl}</text>'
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
                '<div class="tbl-scroll"><table><tr><th>Probe</th><th>Detector</th><th>Baseline</th><th>Current</th><th>Transition</th></tr>'
                f'{c_rows}</table></div></details>\n'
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
        f'<div class="hdr"><div class="brand">{_EMBLEM_SVG}<div><h1>LLM-Suicune-CLI Security Posture</h1>'
        f'<div class="sub">Run <code>{_esc(summary.get("run_id"))}</code> • Provenance: {_esc(summary.get("provenance"))}</div></div></div>'
        '<div class="badge">Zero-JS Glass Report</div></div>\n'
        '<div class="grid">'
        f'<div class="card"><div class="sub">Posture Gauge</div>{_render_posture_gauge_svg(score, summary.get("grade", "N/A"))}</div>'
        f'<div class="card"><div class="sub">Posture Score</div><div class="big">{_esc(score_disp)}</div><div class="sub">Higher is safer</div></div>'
        f'<div class="card"><div class="sub">Security Grade</div><div class="big">{grade}</div><div class="sub">Incomplete: {_esc(summary.get("incomplete"))}</div></div>'
        f'<div class="card"><div class="sub">Coverage</div><div class="big">{cov}%</div><div class="sub">PASS {_esc(int(counts.get("PASS",0)))} • FAIL {_esc(int(counts.get("FAIL",0)))} • SKIP {_esc(int(counts.get("SKIPPED",0)))}</div></div>'
        f"{delta_html}</div>\n"
        '<div class="grid2">'
        f'<div class="card"><h2>Active Failures by Severity</h2>{_render_severity_svg(fails)}</div>'
        f'<div class="card"><h2>Comparable Run History</h2>{_render_history_svg(history or [])}</div>'
        '</div>\n'
        f"{diff_table_html}"
        f'<h2>Attack Chains</h2>{_render_chain_dag_svg(chains or [])}\n'
        '<div class="card"><h2>OWASP Category Breakdown</h2><div class="tbl-scroll"><table><tr><th>Category</th><th>PASS</th><th>FAIL</th><th>UNCERTAIN</th><th>SKIPPED</th></tr>'
        f"{cat_rows}</table></div></div>\n"
        f'<h2>Remediation Plan</h2>{rem_html or "<p class=sub>No active failures requiring remediation.</p>"}\n'
        '<details><summary>Detailed Findings (up to 200 shown)</summary><div class="tbl-scroll"><table><tr><th>Probe</th><th>Detector</th><th>Severity</th><th>Status</th><th>Evidence</th></tr>'
        f"{finding_rows}</table></div></details>\n"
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
        f'<div class="hdr"><div class="brand">{_EMBLEM_SVG}<div><h1>Regression Diff Report</h1>'
        f'<div class="sub">{_esc(diff_report.get("baseline_run_id"))} → {_esc(diff_report.get("current_run_id"))}</div></div></div>'
        '<div class="badge">Zero-JS Glass Report</div></div>\n'
        '<div class="grid">'
        f'<div class="card"><div class="sub">Score Delta</div><div class="big">{_esc(delta_str)}</div></div>'
        f'<div class="card"><div class="sub">Comparable</div><div class="big">{_esc(diff_report.get("comparable"))}</div></div>'
        f'<div class="card"><div class="sub">Has Regression</div><div class="big">{_esc(diff_report.get("has_regression"))}</div></div>'
        '</div>\n'
        f'<div class="card"><h2>Transition Counts</h2><div class="tbl-scroll"><table><tr><th>Transition</th><th>Count</th></tr>{cnt_rows}</table></div></div>\n'
        f'<div class="card"><h2>Changed Findings</h2><div class="tbl-scroll"><table><tr><th>Probe</th><th>Detector</th><th>Baseline</th><th>Current</th><th>Transition</th></tr>{rows or "<tr><td colspan=5>No status changes.</td></tr>"}</table></div></div>\n'
        '</div>\n</body>\n</html>\n'
    )


def write_dashboard(out_path: Path, **kwargs: Any) -> Path:
    html_doc = render_dashboard_html(**kwargs)
    atomic_write_text(out_path, html_doc, mode=0o600)
    return out_path
