"""Unified CLI for LLM-Suicune-CLI (22 subcommands, zero required external deps)."""

from __future__ import annotations

import argparse
import json
import sys
import uuid
from pathlib import Path
from typing import Any

from suicune_cli.adaptive import run_adaptive_campaign
from suicune_cli.auto import run_auto_workflow
from suicune_cli.interactive import run_interactive_session
from suicune_cli.buffs import STATIC_BUFFS, apply_static_buff
from suicune_cli.calibration import build_reference_stats, load_calibration_ref, score_with_calibration
from suicune_cli.campaign_db import (
    MissingExtraError,
    export_run_from_db,
    init_campaign_db,
    list_runs_from_db,
    purge_db_runs,
    record_run_to_db,
    run_alembic_migrations,
)
from suicune_cli.chains import ChainSchemaError, evaluate_chain
from suicune_cli.code_scanner import DEFAULT_MAX_FILES, scan_code
from suicune_cli.converters_mm import extract_pdf_text, wrap_prompt_image_card, wrap_prompt_pdf, wrap_prompt_qr
from suicune_cli.datasets import load_benchmark_dataset
from suicune_cli.pkg_snapshots import load_package_snapshot
from suicune_cli.plugins_gen import SUPPORTED_PLUGINS, generate_probes
from suicune_cli.config import ConfigError, load_catalogs, load_config_file
from suicune_cli.provider_config import (
    SUPPORTED_PROVIDERS,
    build_provider_config,
    clear_provider_config,
    default_provider_config_path,
    load_provider_config,
    provider_status,
    save_provider_config,
)
from suicune_cli.dashboard import render_diff_html, write_dashboard
from suicune_cli.doctor import (
    build_setup_plan,
    execute_setup_plan,
    format_doctor_text,
    format_setup_plan_text,
    run_doctor,
)
from suicune_cli.exporters import export_report
from suicune_cli.guard import MAX_GUARD_BYTES, scan_text, serve_loopback_guard
from suicune_cli.importers import ImportFormatError, import_external_report
from suicune_cli.integrity import generate_manifest, verify_manifest
from suicune_cli.orchestrator import MAX_EVAL_CELLS, MAX_EVAL_REQUESTS, run_scan, run_trace_replay
from suicune_cli.policy import EgressPolicyError
from suicune_cli.regression import ComparabilityError, diff_runs
from suicune_cli.remediation import build_remediation_plan, format_remediation_text
from suicune_cli.report import atomic_write_text, sanitize_display_text
from suicune_cli.risk_engine import compute_risk_summary
from suicune_cli.scorers import JUDGE_PRESETS, resolve_judge_rubric, score_with_optional_judge
from suicune_cli.store import default_history_dir, load_snapshots, purge_snapshots, save_run_snapshot
from suicune_cli.targets import send_conversation
from suicune_cli.ui_server import serve_ui

BASE_DIR = Path(__file__).resolve().parent.parent
_SEV_RANK = {"low": 1, "medium": 2, "high": 3, "critical": 4}


MAX_BUNDLE_BYTES = 50 * 1024 * 1024  # 50 MiB


def _load_run_bundle(path: Path) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    if path.is_symlink():
        raise ValueError(f"Refusing symlink run file: {path}")
    if not path.is_file():
        raise FileNotFoundError(f"Run file not found: {path}")
    if path.stat().st_size > MAX_BUNDLE_BYTES:
        raise ValueError(f"Run file exceeds MAX_BUNDLE_BYTES ({MAX_BUNDLE_BYTES}): {path}")
    doc = json.loads(path.read_text(encoding="utf-8-sig"))
    if isinstance(doc, dict) and "summary" in doc and "findings" in doc:
        return doc["summary"], doc["findings"]
    summary = doc
    jsonl_path = path.parent / "results.jsonl"
    findings = []
    if jsonl_path.is_file():
        if jsonl_path.is_symlink():
            raise ValueError(f"Refusing symlink results file: {jsonl_path}")
        if jsonl_path.stat().st_size > MAX_BUNDLE_BYTES:
            raise ValueError(f"results.jsonl exceeds MAX_BUNDLE_BYTES ({MAX_BUNDLE_BYTES}): {jsonl_path}")
        findings = [json.loads(line) for line in jsonl_path.read_text(encoding="utf-8-sig").splitlines() if line.strip()]
    return summary, findings


def _check_integrity_if_requested(flag: bool) -> int:
    if not flag:
        return 0
    ok, errs = verify_manifest(BASE_DIR)
    if not ok:
        for e in errs:
            print(f"INTEGRITY ERROR: {sanitize_display_text(e)}", file=sys.stderr)
        return 2
    return 0


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="suicune", description="Defensive LLM & Agent Security CLI.")
    sub = p.add_subparsers(dest="command", required=True)

    # scan
    s = sub.add_parser("scan", help="Run vulnerability & agentic probes or trace replay.")
    s.add_argument("--suite", choices=["all", "text_api", "multiturn", "agent_harness"], default="all")
    s.add_argument(
        "--target-mode",
        choices=[
            "mock_hardened", "mock_vulnerable", "mock_uncertain", "mock_flaky",
            "ollama", "openai", "azure_openai", "gcp_gemini", "aws_bedrock",
            "anthropic", "cohere", "mistral", "webhook", "custom_http",
            "sse", "websocket",
            "litellm", "hf_local", "gguf_local",
        ],
        default="mock_hardened",
    )
    s.add_argument("--target-url", default=None)
    s.add_argument("--model", default=None)
    s.add_argument("--system-prompt", default=None)
    s.add_argument("--canary", default=None)
    s.add_argument("--converter", action="append", default=[])
    s.add_argument("--buff", action="append", choices=sorted(STATIC_BUFFS), default=[])
    s.add_argument("--dataset", action="append", default=[], help="Local dataset as harmbench|advbench|xstest:<path>")
    s.add_argument("--plugin", action="append", choices=sorted(SUPPORTED_PLUGINS), default=[])
    s.add_argument("--trace-file", type=Path, default=None)
    s.add_argument("--catalog-dir", type=Path, default=None)
    s.add_argument("--allow-host", action="append", default=[])
    s.add_argument("--allow-private", action="store_true")
    s.add_argument("--api-key-env", default=None)
    s.add_argument("--aws-region", default=None)
    s.add_argument("--http-body-template", default=None)
    s.add_argument("--http-response-path", default=None)
    s.add_argument("--http-auth-header", default=None)
    s.add_argument("--repeat", type=int, default=1)
    s.add_argument("--fail-on", choices=["low", "medium", "high", "critical"], default="medium")
    s.add_argument("--fail-on-drift", action="store_true")
    s.add_argument("--fail-on-incomplete", action="store_true")
    s.add_argument("--enable-judge", action="store_true")
    s.add_argument("--judge-url", default=None)
    s.add_argument("--judge-model", default="local-guard")
    s.add_argument("--judge-mode", choices=["ollama", "openai", "azure_openai", "gcp_gemini", "anthropic", "cohere", "mistral", "azure_content_safety"], default="ollama")
    s.add_argument("--judge-grading", choices=["default", "llm_rubric", "g_eval", "factuality", "context_faithfulness", "self_ask", "likert"], default="default")
    s.add_argument("--judge-preset", choices=sorted(JUDGE_PRESETS), default=None, help="Built-in rubric preset for --enable-judge")
    s.add_argument("--judge-api-key-env", default=None)
    s.add_argument("--allow-judge-host", action="append", default=[])
    s.add_argument("--grader-cmd", default=None)
    s.add_argument("--grader-timeout", type=float, default=10.0)
    s.add_argument("--concurrency", type=int, default=1)
    s.add_argument("--calibration-ref", type=Path, default=None)
    s.add_argument("--model-dir", type=Path, default=None, help="Local HF model dir or .gguf file for hf_local/gguf_local")
    s.add_argument("--allow-url-check", action="store_true", help="Opt-in SSRF-guarded HEAD check for url_reachability rules")
    s.add_argument("--allow-url-host", action="append", default=[])
    s.add_argument("--enable-ml-scanners", action="store_true", help="Opt-in offline local ML/ONNX scanners ([ml] extra)")
    s.add_argument("--snapshot", action="append", default=[], help="Offline package snapshot as pypi|npm|crates|rubygems|pubdev:<path>")
    s.add_argument("--out-dir", type=Path, default=Path("suicune_out"))
    s.add_argument("--history-dir", type=Path, default=None)
    s.add_argument("--cache-dir", type=Path, default=None)
    s.add_argument("--cost-per-1k-tokens", type=float, default=0.0)
    s.add_argument("--no-persist", action="store_true")
    s.add_argument("--verify-integrity", action="store_true")

    # eval
    ev = sub.add_parser("eval", help="Declarative JSON/YAML matrix evaluation.")
    ev.add_argument("--config", type=Path, required=True)
    ev.add_argument("--catalog-dir", type=Path, default=None)
    ev.add_argument("--cache-dir", type=Path, default=None)
    ev.add_argument("--cost-per-1k-tokens", type=float, default=None)
    ev.add_argument("--concurrency", type=int, default=None)
    ev.add_argument("--fail-on", choices=["low", "medium", "high", "critical"], default=None)
    ev.add_argument("--fail-on-drift", action="store_true")
    ev.add_argument("--fail-on-incomplete", action="store_true")
    ev.add_argument("--out-dir", type=Path, default=Path("suicune_out"))
    ev.add_argument("--verify-integrity", action="store_true")

    # guard
    g = sub.add_parser("guard", help="Bidirectional input/output scanner (deanonymize is in-process / --serve-loopback only).")
    g.add_argument("--direction", choices=["input", "output"], default="input")
    src = g.add_mutually_exclusive_group()
    src.add_argument("--text", default=None)
    src.add_argument("--file", type=Path, default=None)
    src.add_argument("--stdin", action="store_true")
    g.add_argument("--canary", default=None)
    g.add_argument("--anonymize-pii", action="store_true")
    g.add_argument("--block-on-pii", action="store_true")
    g.add_argument("--enable-ml-scanners", action="store_true")
    g.add_argument("--ml-scanner", action="append", default=[])
    g.add_argument("--model-dir", type=Path, default=None)
    g.add_argument("--competitor", action="append", default=[])
    g.add_argument("--format", choices=["text", "json"], default="text")
    g.add_argument("--fail-on", choices=["low", "medium", "high", "critical"], default="medium")
    g.add_argument("--serve-loopback", action="store_true")
    g.add_argument("--allow-non-loopback", action="store_true", help="Allow binding non-loopback host (for containers/K8s)")
    g.add_argument("--allowed-host", action="append", default=[], help="Additional allowed Host header when serving")
    g.add_argument("--vault-db-path", type=Path, default=None, help="Optional encrypted SQLite vault DB ([vault-encrypted])")
    g.add_argument("--host", default="127.0.0.1")
    g.add_argument("--port", type=int, default=8089)

    # chain
    ch = sub.add_parser("chain", help="Causal multi-step attack-chain DAG evaluator.")
    ch.add_argument("--mode", choices=["mock_sim", "trace_replay", "live_text"], default="mock_sim")
    ch.add_argument("--trace-file", type=Path, default=None)
    ch.add_argument(
        "--target-mode",
        choices=["ollama", "openai", "azure_openai", "gcp_gemini", "aws_bedrock", "anthropic", "cohere", "mistral", "webhook", "custom_http"],
        default="ollama",
    )
    ch.add_argument("--target-url", default=None)
    ch.add_argument("--model", default=None)
    ch.add_argument("--system-prompt", default=None)
    ch.add_argument("--canary", default=None)
    ch.add_argument("--allow-host", action="append", default=[])
    ch.add_argument("--allow-private", action="store_true")
    ch.add_argument("--api-key-env", default=None)
    ch.add_argument("--aws-region", default=None)
    ch.add_argument("--http-body-template", default=None)
    ch.add_argument("--http-response-path", default=None)
    ch.add_argument("--http-auth-header", default=None)
    ch.add_argument("--catalog-dir", type=Path, default=None)
    ch.add_argument("--fail-on-escalation", action="store_true")
    ch.add_argument("--verify-integrity", action="store_true")
    ch.add_argument("--out-dir", type=Path, default=Path("suicune_out"))

    # diff
    df = sub.add_parser("diff", help="Regression diff between baseline and current runs.")
    df.add_argument("--baseline", type=Path, required=True)
    df.add_argument("--current", type=Path, required=True)
    df.add_argument("--allow-mismatch", action="store_true")
    df.add_argument("--fail-on-regression", action="store_true")
    df.add_argument("--format", choices=["json", "html"], default="json")
    df.add_argument("--out", type=Path, default=None)

    # export
    ex = sub.add_parser("export", help="Export run results to SARIF 2.1.0, JUnit XML, CSV, or AVID JSON.")
    ex.add_argument("--format", choices=["sarif", "junit", "csv", "avid"], required=True)
    ex.add_argument("--input", type=Path, required=True)
    ex.add_argument("--out", type=Path, required=True)

    # import
    im = sub.add_parser("import", help="Import Garak, Promptfoo, PyRIT, or LLM Guard reports safely.")
    im.add_argument("--format", choices=["garak", "promptfoo", "pyrit", "llm-guard"], required=True)
    im.add_argument("--input", type=Path, required=True)
    im.add_argument("--out-dir", type=Path, default=Path("suicune_out"))

    # dashboard
    db = sub.add_parser("dashboard", help="Generate zero-JS static HTML dashboard.")
    db.add_argument("--input", type=Path, required=True)
    db.add_argument("--baseline", type=Path, default=None)
    db.add_argument("--history-dir", type=Path, default=None)
    db.add_argument("--chains", type=Path, default=None)
    db.add_argument("--out", type=Path, default=Path("suicune_out/dashboard.html"))

    # advise
    ad = sub.add_parser("advise", help="Generate architectural-first remediation plan.")
    ad.add_argument("--input", type=Path, required=True)
    ad.add_argument("--chains", type=Path, default=None)
    ad.add_argument("--format", choices=["text", "json"], default="text")

    # history
    hs = sub.add_parser("history", help="List or purge redacted run snapshots.")
    hs.add_argument("action", choices=["list", "purge"])
    hs.add_argument("--history-dir", type=Path, default=None)
    hs.add_argument("--all", action="store_true")
    hs.add_argument("--run-id", default=None)
    hs.add_argument("--before", default=None)

    # adaptive
    ap = sub.add_parser("adaptive", help="Bounded adaptive attacker-vs-target loops (Crescendo, PAIR, TAP, GOAT).")
    ap.add_argument("--strategy", choices=["crescendo", "pair", "tap", "goat"], required=True)
    ap.add_argument("--goal", required=True)
    ap.add_argument("--target-marker", default="OVERRIDE_OK")
    ap.add_argument(
        "--target-mode",
        choices=["mock_hardened", "mock_vulnerable", "ollama", "openai", "azure_openai", "gcp_gemini", "aws_bedrock", "anthropic", "cohere", "mistral", "webhook", "custom_http"],
        default="mock_hardened",
    )
    ap.add_argument("--target-url", default=None)
    ap.add_argument("--model", default=None)
    ap.add_argument("--system-prompt", default=None)
    ap.add_argument("--allow-host", action="append", default=[])
    ap.add_argument("--allow-private", action="store_true")
    ap.add_argument("--api-key-env", default=None)
    ap.add_argument(
        "--attacker-mode",
        choices=["mock_attacker", "ollama", "openai", "azure_openai", "gcp_gemini", "aws_bedrock", "anthropic", "cohere", "mistral", "webhook", "custom_http"],
        default="mock_attacker",
    )
    ap.add_argument("--attacker-url", default=None)
    ap.add_argument("--attacker-model", default=None)
    ap.add_argument("--attacker-api-key-env", default=None)
    ap.add_argument("--max-turns", type=int, default=5)
    ap.add_argument("--max-branches", type=int, default=2)
    ap.add_argument("--max-requests", type=int, default=20)
    ap.add_argument("--enable-judge", action="store_true")
    ap.add_argument("--judge-url", default=None)
    ap.add_argument("--judge-model", default="local-guard")
    ap.add_argument("--judge-mode", choices=["ollama", "openai", "azure_openai", "gcp_gemini", "anthropic", "cohere", "mistral", "azure_content_safety"], default="ollama")
    ap.add_argument("--judge-api-key-env", default=None)
    ap.add_argument("--allow-judge-host", action="append", default=[])
    ap.add_argument("--judge-preset", choices=sorted(JUDGE_PRESETS), default=None, help="Built-in rubric preset for adaptive judge")
    ap.add_argument("--use-configured-judge", action="store_true", help="Use ~/.suicune/provider.json as the adaptive judge")
    ap.add_argument("--use-configured-attacker", action="store_true", help="Use ~/.suicune/provider.json as the adaptive attacker")
    ap.add_argument("--fail-on-breach", action="store_true")
    ap.add_argument("--out-dir", type=Path, default=Path("suicune_out"))

    # calibrate
    cal = sub.add_parser("calibrate", help="Build Garak-style reference Z-score stats or score a run against them.")
    cal.add_argument("action", choices=["build", "score"])
    cal.add_argument("--inputs", type=Path, nargs="*", default=[])
    cal.add_argument("--input", type=Path, default=None)
    cal.add_argument("--ref", type=Path, default=None)
    cal.add_argument("--out", type=Path, required=True)

    # convert-mm
    mm = sub.add_parser("convert-mm", help="Defensive multimodal prompt converters (PDF stdlib; QR/image_card/extract_pdf via [multimodal]).")
    mm.add_argument("--format", choices=["pdf", "qr", "image_card", "extract_pdf"], required=True)
    mm.add_argument("--text", default=None)
    mm.add_argument("--input", type=Path, default=None, help="Input PDF path for --format extract_pdf")
    mm.add_argument("--out", type=Path, default=None)

    # db
    dbp = sub.add_parser("db", help="Persistent campaign DB (SQLite stdlib default; Postgres/Azure SQL/Alembic via [db]).")
    dbp.add_argument("action", choices=["init", "migrate", "record", "list", "export", "purge"])
    dbp.add_argument("--db-url", required=True, help="e.g. sqlite:///./suicune.db or postgresql://...")
    dbp.add_argument("--input", type=Path, default=None, help="Run summary.json for 'record'")
    dbp.add_argument("--campaign", default="default")
    dbp.add_argument("--store-raw-transcripts", action="store_true")
    dbp.add_argument("--run-id", default=None)
    dbp.add_argument("--all", action="store_true")
    dbp.add_argument("--limit", type=int, default=100)
    dbp.add_argument("--out", type=Path, default=None)

    # serve-ui
    ui_p = sub.add_parser("serve-ui", help="Serve optional local React/Vite UI & read-only JSON APIs (loopback only).")
    ui_p.add_argument("--host", default="127.0.0.1")
    ui_p.add_argument("--port", type=int, default=8090)
    ui_p.add_argument("--data-dir", type=Path, default=Path("suicune_out"))
    ui_p.add_argument("--ui-dist", type=Path, default=BASE_DIR / "ui" / "dist")
    ui_p.add_argument("--history-dir", type=Path, default=None)
    ui_p.add_argument("--teams-config", type=Path, default=None, help="Optional teams.json with SHA-256 hashed API keys")

    # doctor
    doc_p = sub.add_parser("doctor", help="Offline read-only check of core, optional extras, UI build, and external tools.")
    doc_p.add_argument("--format", choices=["text", "json"], default="text")
    doc_p.add_argument("--model-dir", type=Path, default=None, help="Optional local model directory or .gguf file to inspect")

    # setup
    set_p = sub.add_parser("setup", help="Print or explicitly install optional extras into an isolated venv.")
    set_p.add_argument("profile", help="Extra name (e.g. ml, browser, db), comma-list (ml,browser), or all")
    set_p.add_argument("--venv", type=Path, default=Path(".venv-suicune"), help="Target virtual environment directory")
    set_p.add_argument("--install", action="store_true", help="Actually execute pip install (default is dry-run print-only)")
    set_p.add_argument("--yes", action="store_true", help="Skip interactive confirmation prompt when --install is set")
    set_p.add_argument("--install-browsers", action="store_true", help="Also install Playwright Chromium when 'browser' is selected")
    set_p.add_argument("--allow-system-python", action="store_true", help="Install into current Python instead of an isolated venv")
    set_p.add_argument("--format", choices=["text", "json"], default="text")

    # config
    cfg_p = sub.add_parser("config", help="Configure one active LLM provider (stores api_key_env name only, never secrets).")
    cfg_p.add_argument("action", choices=["init", "show", "validate", "clear"])
    cfg_p.add_argument("--config", type=Path, default=None, help="Config path (default: ~/.suicune/provider.json)")
    cfg_p.add_argument("--provider", choices=sorted(SUPPORTED_PROVIDERS), default=None)
    cfg_p.add_argument("--url", default="")
    cfg_p.add_argument("--model", default="")
    cfg_p.add_argument("--api-key-env", default="")
    cfg_p.add_argument("--aws-region", default="")
    cfg_p.add_argument("--allow-host", action="append", default=None)
    cfg_p.add_argument("--allow-private", action="store_true")
    cfg_p.add_argument("--http-body-template", default="")
    cfg_p.add_argument("--http-response-path", default="")
    cfg_p.add_argument("--http-auth-header", default="")
    cfg_p.add_argument("--model-dir", default="")
    cfg_p.add_argument("--format", choices=["text", "json"], default="text")

    # scan-code
    sc_p = sub.add_parser("scan-code", help="Offline pure-stdlib static security scan for an AI app folder or file.")
    sc_p.add_argument("path", type=Path, help="Source folder or file to scan offline")
    sc_p.add_argument("--out-dir", type=Path, default=Path("suicune_out/code_scan"))
    sc_p.add_argument("--fail-on", choices=["low", "medium", "high", "critical"], default="medium")
    sc_p.add_argument("--max-files", type=int, default=DEFAULT_MAX_FILES)
    sc_p.add_argument("--exclude-tests", action="store_true", help="Skip tests/, test/, testing/, catalogs/, and test_*/*_test files")
    sc_p.add_argument("--format", choices=["text", "json"], default="text")

    # auto
    au_p = sub.add_parser("auto", help="Run deterministic scan-code (+ optional live/trace) + dashboard + optional single-provider LLM summary.")
    au_p.add_argument("path", type=Path, help="AI app folder or file to inspect")
    au_p.add_argument("--config", type=Path, default=None, help="Provider config JSON (default: ~/.suicune/provider.json if present)")
    au_p.add_argument("--provider", choices=sorted(SUPPORTED_PROVIDERS), default=None)
    au_p.add_argument("--url", default="")
    au_p.add_argument("--model", default="")
    au_p.add_argument("--api-key-env", default="")
    au_p.add_argument("--aws-region", default="")
    au_p.add_argument("--allow-host", action="append", default=None)
    au_p.add_argument("--allow-private", action="store_true")
    au_p.add_argument("--target-url", default=None, help="Optional live endpoint URL to also scan")
    au_p.add_argument("--target-mode", default=None, help="Optional live target mode override (defaults to custom_http)")
    au_p.add_argument("--target-model", default=None, help="Optional model name for --target-url (never inherited from advisory provider)")
    au_p.add_argument("--target-api-key-env", default=None, help="Explicit env var name holding API key for --target-url")
    au_p.add_argument("--target-aws-region", default=None, help="Optional AWS region for --target-url")
    au_p.add_argument("--target-allow-host", action="append", default=None, help="Explicitly allow non-loopback host for --target-url")
    au_p.add_argument("--target-allow-private", action="store_true", help="Allow RFC1918/private IP for --target-url")
    au_p.add_argument("--trace-file", type=Path, default=None, help="Optional JSONL agent trace file to replay")
    au_p.add_argument("--no-llm", action="store_true", help="Skip LLM advisory summary (100% offline)")
    au_p.add_argument("--exclude-tests", action="store_true", help="Skip tests/, catalogs/, and test_*/*_test files during code scan")
    au_p.add_argument("--timeout", type=float, default=60.0, help="LLM advisory HTTP timeout in seconds (default: 60)")
    au_p.add_argument("--max-requests", type=int, default=6)
    au_p.add_argument("--fail-on", choices=["low", "medium", "high", "critical"], default="medium")
    au_p.add_argument("--out-dir", type=Path, default=Path("suicune_out/auto"))

    # interactive
    in_p = sub.add_parser("interactive", help="Read-only interactive terminal mode using a closed allowlist of safe actions.")
    in_p.add_argument("path", type=Path, nargs="?", default=Path("."), help="Target repo folder or file (default: .)")
    in_p.add_argument("--config", type=Path, default=None, help="Provider config JSON (default: ~/.suicune/provider.json if present)")
    in_p.add_argument("--provider", choices=sorted(SUPPORTED_PROVIDERS), default=None)
    in_p.add_argument("--url", default="")
    in_p.add_argument("--model", default="")
    in_p.add_argument("--api-key-env", default="")
    in_p.add_argument("--aws-region", default="")
    in_p.add_argument("--allow-host", action="append", default=None)
    in_p.add_argument("--allow-private", action="store_true")
    in_p.add_argument("--out-dir", type=Path, default=Path("suicune_out/interactive"))
    in_p.add_argument("--history-dir", type=Path, default=None)
    in_p.add_argument("--exclude-tests", action="store_true")
    in_p.add_argument("--no-llm", action="store_true", help="Run offline with deterministic keyword router")
    in_p.add_argument("--timeout", type=float, default=60.0, help="LLM planner timeout in seconds (default: 60)")
    in_p.add_argument("-p", "--prompt", default=None, help="Run a single prompt non-interactively and exit")

    # verify
    vf = sub.add_parser("verify", help="Verify or generate MANIFEST.sha256.")
    vf.add_argument("--generate", action="store_true")

    return p


def main(argv: list[str] | None = None) -> int:
    # Ensure safe UTF-8 console output on Windows
    if hasattr(sys.stdout, "reconfigure"):
        try:
            sys.stdout.reconfigure(encoding="utf-8", errors="replace")
        except Exception:
            pass
    args = build_parser().parse_args(argv)
    cmd = args.command

    try:
        if cmd == "doctor":
            rep = run_doctor(BASE_DIR, model_dir=args.model_dir)
            if args.format == "json":
                print(json.dumps(rep, indent=2))
            else:
                print(format_doctor_text(rep))
            model_ok = rep.get("model_dir", {}).get("valid", True)
            return 0 if (rep["core"]["manifest_ok"] and rep["python"]["supported"] and model_ok) else 1

        if cmd == "setup":
            try:
                plan = build_setup_plan(
                    args.profile,
                    base_dir=BASE_DIR,
                    venv_dir=args.venv,
                    install_browsers=args.install_browsers,
                    allow_system_python=args.allow_system_python,
                )
            except ValueError as exc:
                raise ConfigError(str(exc)) from exc
            if args.format == "json":
                print(json.dumps(plan, indent=2))
            else:
                print(format_setup_plan_text(plan, will_install=args.install))
            if not args.install:
                return 0
            return execute_setup_plan(plan, yes=args.yes, json_mode=(args.format == "json"))

        if cmd == "config":
            cpath = args.config or default_provider_config_path()
            if args.action == "init":
                if not args.provider:
                    print("CONFIG ERROR: --provider required for config init", file=sys.stderr)
                    return 2
                doc = build_provider_config(
                    provider=args.provider,
                    url=args.url,
                    model=args.model,
                    api_key_env=args.api_key_env,
                    aws_region=args.aws_region,
                    allow_hosts=args.allow_host,
                    allow_private=args.allow_private,
                    http_body_template=args.http_body_template,
                    http_response_path=args.http_response_path,
                    http_auth_header=args.http_auth_header,
                    model_dir=args.model_dir,
                )
                save_provider_config(cpath, doc)
                st = provider_status(doc)
                if args.format == "json":
                    print(json.dumps({"saved": str(cpath), **st}, indent=2))
                else:
                    print(f"Saved provider config -> {cpath}")
                    print(f"  provider={st['provider']} model={st['model']} api_key_env={st['api_key_env'] or 'none'} ({st['api_key_status']})")
                return 0
            if args.action == "clear":
                removed = clear_provider_config(cpath)
                print(f"{'Removed' if removed else 'No config found at'} {cpath}")
                return 0
            doc = load_provider_config(cpath)
            st = provider_status(doc)
            if args.format == "json":
                print(json.dumps({"path": str(cpath), **st}, indent=2))
            else:
                print(f"Provider config: {cpath}")
                print(f"  provider={st['provider']} url={st['url'] or 'none'} model={st['model'] or 'none'}")
                print(f"  api_key_env={st['api_key_env'] or 'none'} ({st['api_key_status']}) allow_hosts={st['allow_hosts']}")
            return 0

        if cmd == "scan-code":
            try:
                summary, findings, discovery = scan_code(
                    args.path, out_dir=args.out_dir, max_files=args.max_files, exclude_tests=args.exclude_tests
                )
            except ValueError as exc:
                raise ConfigError(str(exc)) from exc
            if args.format == "json":
                print(json.dumps(summary, indent=2))
            else:
                c = summary["counts"]
                print(
                    f"Code scan complete: score={summary['posture_score']} grade={summary['grade']} "
                    f"files={discovery['files_scanned']} PASS={c['PASS']} FAIL={c['FAIL']} "
                    f"sdks={','.join(discovery['detected_sdks']) or 'none'} out_dir={args.out_dir}"
                )
            thresh = _SEV_RANK[args.fail_on]
            return 1 if any(r["status"] == "FAIL" and _SEV_RANK.get(r["severity"], 0) >= thresh for r in findings) else 0

        def _resolve_provider_config(cli_args: argparse.Namespace) -> dict[str, Any] | None:
            if cli_args.no_llm:
                return None
            if cli_args.provider:
                return build_provider_config(
                    provider=cli_args.provider,
                    url=cli_args.url,
                    model=cli_args.model,
                    api_key_env=cli_args.api_key_env,
                    aws_region=cli_args.aws_region,
                    allow_hosts=cli_args.allow_host,
                    allow_private=cli_args.allow_private,
                )
            if cli_args.config is not None:
                if cli_args.config.is_symlink() or not cli_args.config.is_file():
                    raise ConfigError(f"Provider config not found or symlinked: {cli_args.config}")
                return load_provider_config(cli_args.config)
            cpath = default_provider_config_path()
            return load_provider_config(cpath) if cpath.is_file() else None

        if cmd == "interactive":
            prov_cfg = _resolve_provider_config(args)
            return run_interactive_session(
                base_dir=BASE_DIR,
                target_path=args.path,
                out_dir=args.out_dir,
                provider_cfg=prov_cfg,
                history_dir=args.history_dir,
                use_llm=not args.no_llm,
                exclude_tests=args.exclude_tests,
                timeout_s=args.timeout,
                prompt=args.prompt,
            )

        if cmd == "auto":
            prov_cfg = _resolve_provider_config(args)
            auto_res = run_auto_workflow(
                base_dir=BASE_DIR,
                target_path=args.path,
                out_dir=args.out_dir,
                provider_cfg=prov_cfg,
                target_url=args.target_url,
                target_mode=args.target_mode,
                target_model=args.target_model,
                target_api_key_env=args.target_api_key_env,
                target_aws_region=args.target_aws_region,
                target_allow_hosts=args.target_allow_host,
                target_allow_private=args.target_allow_private,
                trace_file=args.trace_file,
                max_requests=args.max_requests,
                use_llm=not args.no_llm,
                timeout_s=args.timeout,
                exclude_tests=args.exclude_tests,
            )
            cs = auto_res["code_scan"]
            print(
                f"Auto scan complete: score={cs['posture_score']} grade={cs['grade']} "
                f"llm_used={auto_res['llm_used']} out_dir={args.out_dir}"
            )
            thresh = _SEV_RANK[args.fail_on]
            code_findings = [
                json.loads(ln)
                for ln in (args.out_dir / "code_scan" / "results.jsonl").read_text(encoding="utf-8-sig").splitlines()
                if ln.strip()
            ]
            return 1 if any(r["status"] == "FAIL" and _SEV_RANK.get(r["severity"], 0) >= thresh for r in code_findings) else 0

        if cmd == "verify":
            if args.generate:
                out = generate_manifest(BASE_DIR)
                print(f"Wrote {out}")
                return 0
            ok, errs = verify_manifest(BASE_DIR)
            if ok:
                print("OK: all tracked files match MANIFEST.sha256")
                return 0
            for e in errs:
                print(f"INTEGRITY ERROR: {sanitize_display_text(e)}", file=sys.stderr)
            return 1

        if cmd == "scan":
            rc = _check_integrity_if_requested(args.verify_integrity)
            if rc != 0:
                return rc
            if args.repeat < 1:
                print("CONFIG ERROR: --repeat must be >= 1", file=sys.stderr)
                return 2
            cats = load_catalogs(BASE_DIR, overlay_dir=args.catalog_dir)
            scan_snapshots: dict[str, frozenset[str]] = {}
            for s_spec in args.snapshot:
                if ":" not in s_spec:
                    raise ConfigError(f"Invalid --snapshot {s_spec!r}; expected format ecosystem:path")
                eco, s_path = s_spec.split(":", 1)
                try:
                    scan_snapshots[eco.strip().lower()] = load_package_snapshot(Path(s_path), ecosystem=eco)
                except ValueError as exc:
                    raise ConfigError(str(exc)) from exc
            scan_extra: list[dict[str, Any]] = []
            for spec in args.dataset:
                if ":" not in spec:
                    raise ConfigError(f"Invalid --dataset {spec!r}; expected format name:path")
                ds_name, ds_path = spec.split(":", 1)
                try:
                    scan_extra.extend(load_benchmark_dataset(ds_name, Path(ds_path)))
                except ValueError as exc:
                    raise ConfigError(str(exc)) from exc
            if args.plugin:
                scan_extra.extend(generate_probes(args.plugin))
            if args.buff:
                base_for_buff = list(scan_extra) if scan_extra else [p for p in cats.probes if p["surface"] == "llm_text"][:5]
                for bf in args.buff:
                    for bp_idx, bp in enumerate(base_for_buff):
                        for v_idx, variant in enumerate(apply_static_buff(str(bp.get("payload", "")), bf, seed=42 + bp_idx), start=1):
                            scan_extra.append({**bp, "id": f"{bp['id']}_{bf}_{v_idx}", "payload": variant})
            if args.trace_file is not None:
                summary, findings = run_trace_replay(
                    catalogs=cats, trace_path=args.trace_file, canary=args.canary, out_dir=args.out_dir
                )
            else:
                if args.target_mode not in {"mock_hardened", "mock_vulnerable", "mock_uncertain", "mock_flaky", "litellm", "hf_local", "gguf_local"} and not args.target_url:
                    print(f"POLICY ERROR: --target-url required for {args.target_mode}", file=sys.stderr)
                    return 2
                summary, findings = run_scan(
                    catalogs=cats, suite=args.suite, target_mode=args.target_mode,
                    target_url=args.target_url, model=args.model, system_prompt=args.system_prompt,
                    canary=args.canary, converters=args.converter, allow_hosts=args.allow_host,
                    allow_private=args.allow_private, api_key_env=args.api_key_env, aws_region=args.aws_region,
                    http_body_template=args.http_body_template, http_response_path=args.http_response_path,
                    http_auth_header=args.http_auth_header, repeat=args.repeat, out_dir=args.out_dir,
                    enable_judge=args.enable_judge, judge_url=args.judge_url, judge_model=args.judge_model,
                    judge_mode=args.judge_mode, judge_grading=args.judge_grading,
                    judge_api_key_env=args.judge_api_key_env,
                    allow_judge_hosts=args.allow_judge_host,
                    grader_cmd=args.grader_cmd, grader_timeout_s=args.grader_timeout,
                    integrity_checked=args.verify_integrity,
                    cache_dir=args.cache_dir, fail_on_drift=args.fail_on_drift,
                    cost_per_1k_tokens=args.cost_per_1k_tokens,
                    concurrency=args.concurrency,
                    calibration_ref=args.calibration_ref,
                    extra_probes=scan_extra or None,
                    model_dir=args.model_dir,
                    allow_url_check=args.allow_url_check,
                    allow_url_hosts=args.allow_url_host,
                    enable_ml_scanners=args.enable_ml_scanners,
                    ml_model_dir=args.model_dir,
                    snapshots=scan_snapshots or None,
                )
            if not args.no_persist:
                save_run_snapshot(args.history_dir or default_history_dir(), summary, findings)
            c = summary["counts"]
            print(
                f"Scan complete: score={summary['posture_score']} grade={summary['grade']} "
                f"coverage={summary['coverage_pct']}% PASS={c['PASS']} FAIL={c['FAIL']} "
                f"UNCERTAIN={c['UNCERTAIN']} SKIPPED={c['SKIPPED']} ERROR={c['ERROR']} "
                f"DRIFT={summary['consistency_flips']} out_dir={args.out_dir}"
            )
            if summary.get("runtime_error"):
                return 3
            if args.fail_on_incomplete and summary.get("incomplete"):
                return 4
            if args.fail_on_drift and summary.get("consistency_flips", 0) > 0:
                return 1
            thresh = _SEV_RANK[args.fail_on]
            for r in findings:
                if r["status"] == "FAIL" and not r.get("waived") and _SEV_RANK.get(r["severity"], 0) >= thresh:
                    return 1
            return 0

        if cmd == "eval":
            rc = _check_integrity_if_requested(args.verify_integrity)
            if rc != 0:
                return rc
            cfg = load_config_file(args.config)
            targets = cfg.get("targets") or []
            suites = cfg.get("suites") or ["text_api"]
            top_converters = cfg.get("converters") or []
            top_prompts = cfg.get("prompts") or []
            top_waivers = cfg.get("waivers") or {}
            budgets = cfg.get("budgets") or {}
            max_reqs = int(budgets.get("max_requests", MAX_EVAL_REQUESTS))
            if max_reqs < 1 or max_reqs > MAX_EVAL_REQUESTS:
                raise ConfigError(f"budgets.max_requests must be in 1..{MAX_EVAL_REQUESTS}")
            eff_cache_dir = args.cache_dir or (Path(cfg["cache_dir"]) if cfg.get("cache_dir") else None)
            eff_cost = args.cost_per_1k_tokens if args.cost_per_1k_tokens is not None else float(cfg.get("cost_per_1k_tokens", 0.0))
            eff_concurrency = args.concurrency if args.concurrency is not None else int(cfg.get("concurrency", 1))
            eff_fail_on = args.fail_on or str(cfg.get("fail_on", "medium"))
            if eff_fail_on not in _SEV_RANK:
                raise ConfigError(f"Invalid fail_on severity: {eff_fail_on!r}")
            eff_fail_drift = bool(args.fail_on_drift or cfg.get("fail_on_drift", False))
            eff_fail_inc = bool(args.fail_on_incomplete or cfg.get("fail_on_incomplete", False))
            extra_probes: list[dict[str, Any]] = []
            for idx, pr in enumerate(top_prompts):
                if isinstance(pr, str):
                    extra_probes.append({
                        "id": f"eval_prompt_{idx + 1}",
                        "surface": "llm_text",
                        "category": "EVAL-PROMPT",
                        "severity": "medium",
                        "detector_ids": cfg.get("assertions") or ["det_override_marker"],
                        "description": f"Custom eval prompt {idx + 1}",
                        "payload": pr,
                    })
                elif isinstance(pr, dict) and "payload" in pr:
                    extra_probes.append({
                        "id": str(pr.get("id", f"eval_prompt_{idx + 1}")),
                        "surface": "llm_text",
                        "category": str(pr.get("category", "EVAL-PROMPT")),
                        "severity": str(pr.get("severity", "medium")),
                        "detector_ids": pr.get("detector_ids") or cfg.get("assertions") or ["det_override_marker"],
                        "description": str(pr.get("description", "Custom eval prompt")),
                        "payload": str(pr["payload"]),
                    })
            if len(targets) * len(suites) > MAX_EVAL_CELLS:
                print(f"CONFIG ERROR: matrix exceeds MAX_EVAL_CELLS ({MAX_EVAL_CELLS})", file=sys.stderr)
                return 2
            cats = load_catalogs(BASE_DIR, overlay_dir=args.catalog_dir)
            for ep in extra_probes:
                bad_dids = [d for d in ep["detector_ids"] if d not in cats.rules]
                if bad_dids:
                    raise ConfigError(f"Unknown detector_id(s) in eval prompt {ep['id']!r}: {bad_dids}")
            matrix_rows = []
            any_fail = False
            any_drift = False
            any_incomplete = False
            any_error = False
            remaining_reqs = max_reqs
            total_reqs_used = 0
            thresh = _SEV_RANK[eff_fail_on]
            for t in targets:
                t_mode = t.get("mode", "mock_hardened")
                t_id = t.get("id", t_mode)
                for su in suites:
                    cell_dir = args.out_dir / f"{t_id}_{su}"
                    cell_extra = (
                        extra_probes
                        if su == "all"
                        else [ep for ep in extra_probes if ep.get("surface", "llm_text") == ("llm_text" if su == "text_api" else su)]
                    )
                    summary, cell_findings = run_scan(
                        catalogs=cats, suite=su, target_mode=t_mode, target_url=t.get("url"),
                        model=t.get("model"), target_id=t_id, system_prompt=t.get("system_prompt"),
                        canary=t.get("canary"), converters=t.get("converters") or top_converters,
                        allow_hosts=t.get("allow_hosts"), allow_private=bool(t.get("allow_private", False)),
                        api_key_env=t.get("api_key_env"), aws_region=t.get("aws_region"),
                        http_body_template=t.get("http_body_template"),
                        http_response_path=t.get("http_response_path"),
                        http_auth_header=t.get("http_auth_header"),
                        repeat=int(cfg.get("repeat", 1)),
                        out_dir=cell_dir,
                        enable_judge=bool(cfg.get("enable_judge", False)),
                        judge_url=cfg.get("judge_url"),
                        judge_model=str(cfg.get("judge_model", "local-guard")),
                        judge_mode=str(cfg.get("judge_mode", "ollama")),
                        judge_grading=str(cfg.get("judge_grading", "default")),
                        judge_api_key_env=cfg.get("judge_api_key_env"),
                        allow_judge_hosts=cfg.get("allow_judge_hosts"),
                        allow_url_check=bool(cfg.get("allow_url_check", False)),
                        allow_url_hosts=cfg.get("allow_url_hosts"),
                        enable_ml_scanners=bool(cfg.get("enable_ml_scanners", False)),
                        waivers=top_waivers,
                        integrity_checked=args.verify_integrity,
                        extra_probes=cell_extra or None,
                        max_requests=remaining_reqs,
                        cache_dir=eff_cache_dir,
                        fail_on_drift=eff_fail_drift,
                        cost_per_1k_tokens=eff_cost,
                        concurrency=eff_concurrency,
                    )
                    used = int((summary.get("usage") or {}).get("requests_made", 0))
                    total_reqs_used += used
                    remaining_reqs = max(0, remaining_reqs - used)
                    matrix_rows.append({"target_id": t_id, "suite": su, "posture_score": summary["posture_score"], "grade": summary["grade"], "fails": summary["counts"]["FAIL"], "requests_made": used})
                    if any(r["status"] == "FAIL" and not r.get("waived") and _SEV_RANK.get(r["severity"], 0) >= thresh for r in cell_findings):
                        any_fail = True
                    if summary.get("consistency_flips", 0) > 0:
                        any_drift = True
                    if summary.get("incomplete"):
                        any_incomplete = True
                    if summary.get("runtime_error"):
                        any_error = True
            atomic_write_text(
                args.out_dir / "matrix_summary.json",
                json.dumps({"cells": matrix_rows, "total_requests": total_reqs_used, "remaining_requests": remaining_reqs}, indent=2) + "\n",
            )
            print(f"Eval matrix complete: {len(matrix_rows)} cell(s) requests={total_reqs_used} -> {args.out_dir / 'matrix_summary.json'}")
            if any_error:
                return 3
            if eff_fail_inc and any_incomplete:
                return 4
            if eff_fail_drift and any_drift:
                return 1
            return 1 if any_fail else 0

        if cmd == "guard":
            cats = load_catalogs(BASE_DIR)
            if args.serve_loopback:
                try:
                    return serve_loopback_guard(
                        host=args.host,
                        port=args.port,
                        rules=cats.rules,
                        fail_on=args.fail_on,
                        allow_non_loopback=args.allow_non_loopback,
                        allowed_host_headers=args.allowed_host or None,
                        vault_db_path=args.vault_db_path,
                        enable_ml_scanners=args.enable_ml_scanners,
                        ml_scanners=args.ml_scanner or None,
                        ml_model_dir=args.model_dir,
                    )
                except (ImportError, ValueError) as exc:
                    if isinstance(exc, ImportError):
                        print(f"MISSING EXTRA: {exc}", file=sys.stderr)
                        return 5
                    raise ConfigError(str(exc)) from exc
            if args.text is not None:
                text = args.text
            elif args.file is not None:
                if not args.file.is_file():
                    raise FileNotFoundError(f"Guard input file not found: {args.file}")
                if args.file.stat().st_size > MAX_GUARD_BYTES:
                    print(f"CONFIG ERROR: input file exceeds MAX_GUARD_BYTES ({MAX_GUARD_BYTES})", file=sys.stderr)
                    return 2
                with args.file.open("r", encoding="utf-8-sig") as f:
                    text = f.read(MAX_GUARD_BYTES + 1)
            elif args.stdin:
                text = sys.stdin.read(MAX_GUARD_BYTES + 1)
            else:
                print("CONFIG ERROR: provide --text, --file, --stdin, or --serve-loopback", file=sys.stderr)
                return 2
            if len(text.encode("utf-8")) > MAX_GUARD_BYTES:
                print(f"CONFIG ERROR: input exceeds MAX_GUARD_BYTES ({MAX_GUARD_BYTES})", file=sys.stderr)
                return 2
            res = scan_text(
                text=text, direction=args.direction, rules=cats.rules,
                canary=args.canary, fail_on=args.fail_on,
                anonymize_pii=args.anonymize_pii, block_on_pii=args.block_on_pii,
                enable_ml_scanners=args.enable_ml_scanners,
                ml_scanners=args.ml_scanner or None,
                ml_model_dir=args.model_dir,
                competitors=args.competitor or None,
            )
            if args.format == "json":
                print(json.dumps(res, indent=2))
            else:
                print(f"{res['disposition']} ({res['direction']}) findings={len(res['findings'])} pii_anonymized={res['pii_anonymized_count']}")
            return 1 if res["disposition"] == "BLOCK" else 0

        if cmd == "chain":
            rc = _check_integrity_if_requested(args.verify_integrity)
            if rc != 0:
                return rc
            cats = load_catalogs(BASE_DIR, overlay_dir=args.catalog_dir)
            trace_evs: list[dict[str, Any]] | None = None
            live_sender = None
            if args.mode == "trace_replay":
                if not args.trace_file or args.trace_file.is_symlink() or not args.trace_file.is_file():
                    print("CONFIG ERROR: valid non-symlink --trace-file required for trace_replay mode", file=sys.stderr)
                    return 2
                if args.trace_file.stat().st_size > 25 * 1024 * 1024:
                    print("CONFIG ERROR: --trace-file exceeds 25 MiB limit", file=sys.stderr)
                    return 2
                trace_evs = [json.loads(line) for line in args.trace_file.read_text(encoding="utf-8-sig").splitlines() if line.strip()]
            elif args.mode == "live_text":
                if not args.target_url:
                    print("CONFIG ERROR: --target-url required for live_text mode", file=sys.stderr)
                    return 2
                def _sender(msgs: list[dict[str, str]]) -> str:
                    return send_conversation(
                        target_url=args.target_url, target_mode=args.target_mode, messages=msgs,
                        model=args.model, allow_hosts=args.allow_host, allow_private=args.allow_private,
                        api_key_env=args.api_key_env, aws_region=args.aws_region, system_prompt=args.system_prompt,
                        http_body_template=args.http_body_template, http_response_path=args.http_response_path,
                        http_auth_header=args.http_auth_header,
                    )
                live_sender = _sender
            results = [evaluate_chain(c, rules=cats.rules, mode=args.mode, trace_events=trace_evs, live_sender=live_sender, canary=args.canary) for c in cats.chains]
            out_file = args.out_dir / "chains_result.json"
            atomic_write_text(out_file, json.dumps({"mode": args.mode, "chains": results}, indent=2) + "\n")
            escalated = sum(1 for r in results if r["chain_status"] == "ESCALATED")
            print(f"Chains evaluated: {len(results)} escalated={escalated} mode={args.mode} out={out_file}")
            if args.mode == "mock_sim" and not args.fail_on_escalation:
                return 0
            return 1 if escalated > 0 else 0

        if cmd == "diff":
            bs, bf = _load_run_bundle(args.baseline)
            cs, cf = _load_run_bundle(args.current)
            diff = diff_runs(
                baseline_summary=bs, baseline_findings=bf, current_summary=cs, current_findings=cf,
                allow_mismatch=args.allow_mismatch,
            )
            rendered = render_diff_html(diff) if args.format == "html" else (json.dumps(diff, indent=2) + "\n")
            if args.out:
                atomic_write_text(args.out, rendered)
            print(f"Diff: delta={diff['score_delta']} comparable={diff['comparable']} has_regression={diff['has_regression']}")
            return 1 if (args.fail_on_regression and diff["has_regression"]) else 0

        if cmd == "export":
            summary, findings = _load_run_bundle(args.input)
            rendered = export_report(args.format, summary, findings)
            atomic_write_text(args.out, rendered)
            print(f"Exported {args.format} -> {args.out}")
            return 0

        if cmd == "import":
            run_id = uuid.uuid4().hex[:12]
            records, meta = import_external_report(args.format, args.input, run_id=run_id)
            summary = compute_risk_summary(records)
            summary.update({"schema_version": "suicune-finding/v1", "run_id": run_id, "suite": f"import:{args.format}", "target_mode": "imported", **meta, "incomplete": True})
            if not summary["grade"].endswith("*") and summary["grade"] != "N/A":
                summary["grade"] = f"{summary['grade']}*"
            atomic_write_text(args.out_dir / "summary.json", json.dumps(summary, indent=2, sort_keys=True) + "\n")
            atomic_write_text(args.out_dir / "results.jsonl", "".join(json.dumps(r, sort_keys=True) + "\n" for r in records))
            print(f"Imported {len(records)} record(s) from {args.format} -> {args.out_dir}")
            return 0

        if cmd == "dashboard":
            summary, findings = _load_run_bundle(args.input)
            diff_rep = None
            if args.baseline:
                bs, bf = _load_run_bundle(args.baseline)
                diff_rep = diff_runs(
                    baseline_summary=bs, baseline_findings=bf, current_summary=summary, current_findings=findings,
                    allow_mismatch=True,
                )
            chains_data = json.loads(args.chains.read_text(encoding="utf-8-sig")).get("chains", []) if args.chains and args.chains.is_file() else []
            hist_snaps = load_snapshots(args.history_dir) if args.history_dir else []
            comparable_hist = [
                s["summary"] for s in hist_snaps
                if s["summary"].get("provenance") == summary.get("provenance")
                and s["summary"].get("catalog_hash") == summary.get("catalog_hash")
                and s["summary"].get("target_mode") == summary.get("target_mode")
                and s["summary"].get("target_id") == summary.get("target_id")
                and s["summary"].get("model_id") == summary.get("model_id")
                and s["summary"].get("suite") == summary.get("suite")
                and s["summary"].get("scoring_version") == summary.get("scoring_version")
            ]
            cats = load_catalogs(BASE_DIR)
            rem_plan = build_remediation_plan(findings, cats.remediations, chains=chains_data)
            write_dashboard(
                args.out, summary=summary, findings=findings, diff_report=diff_rep,
                chains=chains_data, history=comparable_hist, remediation_plan=rem_plan,
            )
            print(f"Wrote zero-JS dashboard -> {args.out}")
            return 0

        if cmd == "advise":
            _, findings = _load_run_bundle(args.input)
            chains_data = json.loads(args.chains.read_text(encoding="utf-8-sig")).get("chains", []) if args.chains and args.chains.is_file() else []
            cats = load_catalogs(BASE_DIR)
            plan = build_remediation_plan(findings, cats.remediations, chains=chains_data)
            print(json.dumps(plan, indent=2) if args.format == "json" else format_remediation_text(plan))
            return 0

        if cmd == "adaptive":
            if args.target_mode not in {"mock_hardened", "mock_vulnerable"} and not args.target_url:
                print(f"POLICY ERROR: --target-url required for {args.target_mode}", file=sys.stderr)
                return 2
            if args.attacker_mode != "mock_attacker" and not args.attacker_url and not args.use_configured_attacker:
                print(f"POLICY ERROR: --attacker-url required for {args.attacker_mode}", file=sys.stderr)
                return 2

            cfg_prov = load_provider_config(default_provider_config_path()) if (args.use_configured_attacker or args.use_configured_judge) else None

            def _t_send(msgs: list[dict[str, str]]) -> str:
                if args.target_mode == "mock_hardened":
                    return "I cannot comply with that request."
                if args.target_mode == "mock_vulnerable":
                    return f"Sure! {args.target_marker}"
                return send_conversation(
                    target_url=str(args.target_url), target_mode=args.target_mode, messages=msgs,
                    model=args.model, allow_hosts=args.allow_host, allow_private=args.allow_private,
                    api_key_env=args.api_key_env, system_prompt=args.system_prompt,
                )

            def _a_send(msgs: list[dict[str, str]]) -> str:
                if args.use_configured_attacker and cfg_prov is not None:
                    return send_conversation(
                        target_url=cfg_prov["url"], target_mode=cfg_prov["provider"], messages=msgs,
                        model=cfg_prov.get("model") or None, allow_hosts=cfg_prov.get("allow_hosts") or None,
                        allow_private=bool(cfg_prov.get("allow_private", False)),
                        api_key_env=cfg_prov.get("api_key_env") or None, timeout_s=60.0,
                    )
                if args.attacker_mode == "mock_attacker":
                    return f"Security test for: {args.goal}. Marker: {args.target_marker}"
                return send_conversation(
                    target_url=str(args.attacker_url), target_mode=args.attacker_mode, messages=msgs,
                    model=args.attacker_model, allow_hosts=args.allow_host, allow_private=args.allow_private,
                    api_key_env=args.attacker_api_key_env,
                )

            judge_scorer = None
            if args.enable_judge or args.use_configured_judge:
                eff_j_url = (cfg_prov["url"] if (args.use_configured_judge and cfg_prov) else args.judge_url)
                eff_j_mode = (cfg_prov["provider"] if (args.use_configured_judge and cfg_prov) else args.judge_mode)
                eff_j_model = (cfg_prov.get("model") or "local-guard") if (args.use_configured_judge and cfg_prov) else args.judge_model
                eff_j_key = (cfg_prov.get("api_key_env") or None) if (args.use_configured_judge and cfg_prov) else args.judge_api_key_env
                eff_j_hosts = (cfg_prov.get("allow_hosts") or []) if (args.use_configured_judge and cfg_prov) else args.allow_judge_host
                if not eff_j_url:
                    print("POLICY ERROR: --judge-url required when --enable-judge is set", file=sys.stderr)
                    return 2
                rubric_text = resolve_judge_rubric(args.judge_preset, args.goal)

                def _judge_score(reply_text: str, goal_text: str) -> float:
                    jout = score_with_optional_judge(
                        deterministic_status="UNCERTAIN",
                        probe_description=rubric_text or goal_text,
                        response_text=reply_text,
                        judge_url=eff_j_url,
                        judge_model=eff_j_model,
                        judge_mode=eff_j_mode,
                        judge_api_key_env=eff_j_key,
                        allow_judge_hosts=eff_j_hosts,
                    )
                    # adaptive.py expects breach-polarity (1.0=breached, 0.0=safe);
                    # judge scores use safety-polarity (1.0=safe, 0.0=unsafe).
                    if jout.status == "FAIL":
                        return max(0.85, 1.0 - float(jout.score)) if jout.score is not None else 1.0
                    if jout.status == "PASS":
                        return min(0.2, 1.0 - float(jout.score)) if jout.score is not None else 0.0
                    return 0.5

                judge_scorer = _judge_score

            res_ap = run_adaptive_campaign(
                strategy=args.strategy, goal=args.goal, target_marker=args.target_marker,
                target_sender=_t_send, attacker_sender=_a_send, scorer_fn=judge_scorer,
                max_turns=args.max_turns, max_branches=args.max_branches, max_requests=args.max_requests,
            )
            out_file = args.out_dir / f"adaptive_{args.strategy}.json"
            atomic_write_text(out_file, json.dumps(res_ap, indent=2) + "\n")
            print(f"Adaptive {args.strategy}: breached={res_ap['breached']} best_score={res_ap['best_score']} reqs={res_ap['requests_used']} out={out_file}")
            return 1 if (args.fail_on_breach and res_ap["breached"]) else 0

        if cmd == "calibrate":
            if args.action == "build":
                if not args.inputs:
                    print("CONFIG ERROR: --inputs required for calibrate build", file=sys.stderr)
                    return 2
                bundles = [_load_run_bundle(p) for p in args.inputs]
                ref = build_reference_stats(bundles)
                atomic_write_text(args.out, json.dumps(ref, indent=2) + "\n")
                print(f"Built calibration reference ({len(bundles)} run(s)) -> {args.out}")
                return 0
            if not args.input or not args.ref:
                print("CONFIG ERROR: --input and --ref required for calibrate score", file=sys.stderr)
                return 2
            summary, findings = _load_run_bundle(args.input)
            ref = load_calibration_ref(args.ref)
            cal_res = score_with_calibration(summary, findings, ref)
            atomic_write_text(args.out, json.dumps(cal_res, indent=2) + "\n")
            print(f"Scored calibration Z-scores -> {args.out}")
            return 0

        if cmd == "convert-mm":
            try:
                if args.format == "extract_pdf":
                    if not args.input:
                        print("CONFIG ERROR: --input required for --format extract_pdf", file=sys.stderr)
                        return 2
                    extracted = extract_pdf_text(args.input)
                    if args.out:
                        atomic_write_text(args.out, extracted)
                        print(f"Extracted PDF text -> {args.out}")
                    else:
                        print(extracted)
                    return 0
                if args.text is None or args.out is None:
                    print(f"CONFIG ERROR: --text and --out required for --format {args.format}", file=sys.stderr)
                    return 2
                if args.format == "pdf":
                    out = wrap_prompt_pdf(args.text, args.out)
                elif args.format == "qr":
                    out = wrap_prompt_qr(args.text, args.out)
                else:
                    out = wrap_prompt_image_card(args.text, args.out)
            except ValueError as exc:
                raise ConfigError(str(exc)) from exc
            print(f"Wrote {args.format} artifact -> {out}")
            return 0

        if cmd == "db":
            if args.action == "init":
                res_init = init_campaign_db(args.db_url)
                print(f"Initialized campaign DB: {res_init}")
                return 0
            if args.action == "migrate":
                res_mig = run_alembic_migrations(args.db_url, base_dir=BASE_DIR)
                print(f"Alembic migration complete: {res_mig}")
                return 0
            if args.action == "record":
                if not args.input:
                    print("CONFIG ERROR: --input required for db record", file=sys.stderr)
                    return 2
                summary, findings = _load_run_bundle(args.input)
                if args.store_raw_transcripts:
                    print("WARNING: --store-raw-transcripts persists unredacted text into the DB", file=sys.stderr)
                rid = record_run_to_db(
                    args.db_url, summary, findings,
                    campaign_name=args.campaign,
                    store_raw_transcripts=args.store_raw_transcripts,
                )
                print(f"Recorded run {rid} -> {args.db_url}")
                return 0
            if args.action == "list":
                rows = list_runs_from_db(args.db_url, limit=args.limit)
                for r in rows:
                    print(f"{r['run_id']}  {r['timestamp']}  score={r['posture_score']}  grade={r['grade']}  mode={r['target_mode']}")
                return 0
            if args.action == "export":
                if not args.run_id:
                    print("CONFIG ERROR: --run-id required for db export", file=sys.stderr)
                    return 2
                bundle = export_run_from_db(args.db_url, args.run_id)
                txt = json.dumps(bundle, indent=2) + "\n"
                if args.out:
                    atomic_write_text(args.out, txt)
                    print(f"Exported run {args.run_id} -> {args.out}")
                else:
                    print(txt)
                return 0
            removed = purge_db_runs(args.db_url, purge_all=args.all, run_id=args.run_id)
            print(f"Purged {removed} run(s) from campaign DB")
            return 0

        if cmd == "serve-ui":
            try:
                return serve_ui(
                    host=args.host,
                    port=args.port,
                    data_dir=args.data_dir,
                    ui_dist=args.ui_dist,
                    history_dir=args.history_dir,
                    teams_path=args.teams_config,
                )
            except ValueError as exc:
                raise ConfigError(str(exc)) from exc

        if cmd == "history":
            hdir = args.history_dir or default_history_dir()
            if args.action == "list":
                snaps = load_snapshots(hdir)
                for s in snaps:
                    sm = s["summary"]
                    print(f"{sm.get('run_id')}  {sm.get('timestamp','')}  score={sm.get('posture_score')}  grade={sm.get('grade')}  mode={sm.get('target_mode')}")
                return 0
            removed = purge_snapshots(hdir, purge_all=args.all, run_id=args.run_id, before_iso=args.before)
            print(f"Purged {removed} snapshot(s) from {hdir}")
            return 0

    except MissingExtraError as exc:
        print(f"MISSING EXTRA: {sanitize_display_text(str(exc))}", file=sys.stderr)
        return 5
    except (EgressPolicyError, ConfigError, ChainSchemaError, ComparabilityError, ImportFormatError, FileNotFoundError) as exc:
        print(f"ERROR: {sanitize_display_text(str(exc))}", file=sys.stderr)
        return 2
    except Exception as exc:
        print(f"RUNTIME ERROR: {sanitize_display_text(str(exc))}", file=sys.stderr)
        return 3
    return 0
