"""Bounded single-provider auto-orchestrator (`suicune auto <path>`).

Deterministic Suicune checks (`scan-code`, optional `scan`/`trace_replay`, `dashboard`,
`advise`) ALWAYS compute the real posture score and grade.
The optional single configured LLM receives ONLY HMAC-redacted finding metadata
(never raw source code or secrets) and produces an advisory summary.
"""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any, Callable

from suicune_cli.code_scanner import scan_code
from suicune_cli.config import load_catalogs
from suicune_cli.dashboard import write_dashboard
from suicune_cli.orchestrator import run_scan, run_trace_replay
from suicune_cli.provider_config import call_configured_provider
from suicune_cli.remediation import build_remediation_plan
from suicune_cli.report import atomic_write_text

MAX_AUTO_REQUESTS = 10
DEFAULT_AUTO_TIMEOUT_S = 60.0
REAL_COMMANDS = frozenset(
    {
        "scan", "eval", "guard", "chain", "diff", "export", "import", "dashboard",
        "advise", "history", "calibrate", "adaptive", "db", "convert-mm", "serve-ui",
        "doctor", "setup", "verify", "config", "scan-code", "auto", "interactive",
    }
)
_SUICUNE_CMD_RE = re.compile(r"\bsuicune\s+([a-z][a-z0-9-]*)")


_IGNORE_CMD_WORDS = frozenset({"command", "cli", "tool", "report", "dashboard", "security"})


def _flag_unknown_cli_commands(text: str) -> list[str]:
    """Detect hallucinated `suicune <subcommand>` references in advisory LLM text."""
    seen: list[str] = []
    for cmd in _SUICUNE_CMD_RE.findall((text or "").lower()):
        if cmd not in REAL_COMMANDS and cmd not in _IGNORE_CMD_WORDS and cmd not in seen:
            seen.append(cmd)
    return seen


def _build_redacted_llm_prompt(summary: dict[str, Any], findings: list[dict[str, Any]], discovery: dict[str, Any]) -> str:
    """Construct a safe metadata-only prompt (zero raw source lines or secrets)."""
    rule_counts: dict[str, int] = {}
    for rec in findings:
        if rec.get("status") == "FAIL":
            did = str(rec.get("detector_id", "unknown"))
            rule_counts[did] = rule_counts.get(did, 0) + 1
    payload = {
        "posture_score": summary.get("posture_score"),
        "grade": summary.get("grade"),
        "counts": summary.get("counts"),
        "active_fails_by_severity": summary.get("active_fails_by_severity"),
        "failed_rule_counts": rule_counts,
        "detected_sdks": discovery.get("detected_sdks", []),
        "detected_routes": discovery.get("detected_routes", []),
        "env_var_names_only": discovery.get("env_var_names", []),
    }
    valid_list = ", ".join(sorted(REAL_COMMANDS))
    return (
        "You are a defensive AI security advisor. Below is an HMAC-redacted JSON summary "
        "produced by LLM-Suicune-CLI (no raw source code or secrets are included). "
        "Do NOT invent a new score or grade. "
        f"ONLY suggest Suicune commands from this exact list: [{valid_list}]. "
        "Never invent commands like `suicune update` or `suicune fix`. "
        "Write a concise, plain-English summary with: "
        "(1) Top 3 risks, (2) Immediate fixes in priority order, and (3) Next valid Suicune command to run.\n\n"
        f"{json.dumps(payload, indent=2)}"
    )


def run_auto_workflow(
    *,
    base_dir: Path,
    target_path: Path,
    out_dir: Path,
    provider_cfg: dict[str, Any] | None = None,
    target_url: str | None = None,
    target_mode: str | None = None,
    target_model: str | None = None,
    target_api_key_env: str | None = None,
    target_aws_region: str | None = None,
    target_allow_hosts: list[str] | None = None,
    target_allow_private: bool = False,
    trace_file: Path | None = None,
    max_requests: int = 6,
    use_llm: bool = True,
    timeout_s: float = DEFAULT_AUTO_TIMEOUT_S,
    exclude_tests: bool = False,
    llm_fn: Callable[[dict[str, Any], list[dict[str, str]]], str] | None = None,
) -> dict[str, Any]:
    """Run deterministic code/live/trace checks + dashboard + optional redacted LLM advice."""
    reqs_cap = max(1, min(MAX_AUTO_REQUESTS, int(max_requests)))
    eff_timeout = max(5.0, min(300.0, float(timeout_s)))
    out_dir.mkdir(parents=True, exist_ok=True)
    cats = load_catalogs(base_dir)

    # 1. Deterministic offline source-code scan (always runs first)
    code_summary, code_findings, discovery = scan_code(
        target_path, out_dir=out_dir / "code_scan", exclude_tests=exclude_tests
    )

    # 2. Optional live scan (ONLY when --target-url is explicitly provided).
    # Security boundary: NEVER forward advisory LLM credentials (provider_cfg) to --target-url.
    live_summary: dict[str, Any] | None = None
    if target_url:
        eff_mode = target_mode or "custom_http"
        live_summary, _ = run_scan(
            catalogs=cats,
            suite="text_api",
            target_mode=eff_mode,
            target_url=target_url,
            model=target_model or None,
            api_key_env=target_api_key_env or None,
            aws_region=target_aws_region or None,
            allow_hosts=target_allow_hosts or None,
            allow_private=bool(target_allow_private),
            out_dir=out_dir / "live_scan",
            max_requests=reqs_cap,
        )

    # 3. Optional trace replay (ONLY when --trace-file is explicitly provided)
    trace_summary: dict[str, Any] | None = None
    if trace_file is not None:
        trace_summary, _ = run_trace_replay(
            catalogs=cats,
            trace_path=trace_file,
            out_dir=out_dir / "trace_scan",
        )

    # 4. Dashboard + remediation plan + starter suicune.json
    rem_plan = build_remediation_plan(code_findings, cats.remediations)
    write_dashboard(out_dir / "dashboard.html", summary=code_summary, findings=code_findings, remediation_plan=rem_plan)
    atomic_write_text(out_dir / "remediation.json", json.dumps(rem_plan, indent=2) + "\n")

    suggested_cfg = {
        "targets": [
            {
                "id": "my_app",
                "mode": "custom_http",
                "url": f"http://127.0.0.1:8000{(discovery['detected_routes'][0] if discovery['detected_routes'] else '/chat')}",
                "http_body_template": '{"message": {{prompt_json}}, "history": {{messages_json}}}',
                "http_response_path": "reply",
            }
        ],
        "suites": ["text_api"],
        "repeat": 2,
    }
    atomic_write_text(out_dir / "suggested_suicune.json", json.dumps(suggested_cfg, indent=2) + "\n")

    # 5. Optional single-provider LLM advisory summary (metadata only, never overrides score!)
    llm_used = False
    llm_note = "disabled (--no-llm or no provider configured)"
    llm_advice = ""
    hallucinated_cmds: list[str] = []
    if use_llm and provider_cfg is not None:
        prompt = _build_redacted_llm_prompt(code_summary, code_findings, discovery)
        caller = llm_fn or (lambda cfg, msgs: call_configured_provider(cfg, msgs, timeout_s=eff_timeout))
        try:
            llm_advice = caller(provider_cfg, [{"role": "user", "content": prompt}])
            hallucinated_cmds = _flag_unknown_cli_commands(llm_advice)
            llm_used = True
            llm_note = f"advisory generated via {provider_cfg['provider']}"
        except Exception as exc:
            llm_note = f"LLM summary skipped (deterministic results unaffected): {exc}"

    report_lines = [
        "# LLM-Suicune-CLI Auto Report",
        "",
        f"- **Scanned Path:** `{target_path}`",
        f"- **Code Scan Score:** `{code_summary['posture_score']}` / Grade `{code_summary['grade']}`",
        f"- **Files Scanned:** `{discovery['files_scanned']}`",
        f"- **Detected SDKs:** `{', '.join(discovery['detected_sdks']) or 'none'}`",
        f"- **LLM Advisory Status:** `{llm_note}`",
        "",
        "## Artifacts Generated",
        "- `code_scan/summary.json`, `report.md`, `results.jsonl`, `audit_checklist.md`",
        "- `dashboard.html` (offline zero-JS dashboard)",
        "- `remediation.json`",
        "- `suggested_suicune.json` (starter config — review before running live scans)",
    ]
    if live_summary is not None:
        report_lines.append(f"- `live_scan/summary.json` (score `{live_summary['posture_score']}`, grade `{live_summary['grade']}`)")
    if trace_summary is not None:
        report_lines.append(f"- `trace_scan/summary.json` (score `{trace_summary['posture_score']}`, grade `{trace_summary['grade']}`)")
    if llm_advice:
        report_lines.extend(["", "## Advisory Summary (Generated by Configured LLM)", "", llm_advice.strip()])
        if hallucinated_cmds:
            bad = ", ".join(f"`suicune {c}`" for c in hallucinated_cmds)
            report_lines.extend(["", f"> **Note:** The LLM mentioned unknown command(s): {bad}. Ignore those; run `suicune --help` for valid commands."])

    atomic_write_text(out_dir / "auto_report.md", "\n".join(report_lines) + "\n")

    auto_summary = {
        "schema_version": "suicune-auto/v1",
        "target_path": str(target_path),
        "code_scan": {
            "posture_score": code_summary["posture_score"],
            "grade": code_summary["grade"],
            "counts": code_summary["counts"],
        },
        "live_scan": (
            {"posture_score": live_summary["posture_score"], "grade": live_summary["grade"], "counts": live_summary["counts"]}
            if live_summary is not None
            else None
        ),
        "trace_scan": (
            {"posture_score": trace_summary["posture_score"], "grade": trace_summary["grade"], "counts": trace_summary["counts"]}
            if trace_summary is not None
            else None
        ),
        "discovery": discovery,
        "llm_used": llm_used,
        "llm_note": llm_note,
        "hallucinated_commands": hallucinated_cmds,
        "out_dir": str(out_dir),
    }
    atomic_write_text(out_dir / "auto_summary.json", json.dumps(auto_summary, indent=2) + "\n")
    return auto_summary
