"""Pure-stdlib offline static security scanner for AI/LLM source code (`scan-code`).

Zero network calls, zero code execution, zero third-party deps.
Outputs standard Suicune `summary.json`, `results.jsonl`, `report.md`, and `audit_checklist.md`
so `dashboard`, `advise`, `diff`, and `export` work out of the box.
"""

from __future__ import annotations

import ast
import datetime as dt
import os
import re
import uuid
from pathlib import Path
from typing import Any

from suicune_cli import SCHEMA_VERSION
from suicune_cli.report import _SECRET_RE, new_ephemeral_hmac_key, redact_evidence, write_audit_checklist, write_run_reports
from suicune_cli.risk_engine import compute_risk_summary

SKIP_DIRS = frozenset(
    {
        ".git",
        ".hg",
        ".svn",
        ".venv",
        "venv",
        "env",
        "node_modules",
        "__pycache__",
        ".mypy_cache",
        ".pytest_cache",
        ".ruff_cache",
        "dist",
        "build",
        "suicune_out",
        "demo_out",
        "vendor",
    }
)
TEST_EXCLUDE_DIRS = frozenset({"tests", "test", "testing", "catalogs"})
AST_HANDLED_RULES = frozenset({"sc_code_exec_sink", "sc_sql_interpolation", "sc_tls_disabled"})
SCAN_EXTENSIONS = frozenset(
    {".py", ".js", ".ts", ".tsx", ".jsx", ".mjs", ".cjs", ".go", ".java", ".cs", ".rb", ".php", ".json", ".yaml", ".yml"}
)
MAX_FILE_BYTES = 1024 * 1024  # 1 MiB
DEFAULT_MAX_FILES = 2000
HARD_MAX_FILES = 5000

_STATIC_RULES: tuple[tuple[str, str, str, re.Pattern[str], str], ...] = (
    (
        "sc_hardcoded_secret",
        "critical",
        "OWASP-LLM02",
        _SECRET_RE,
        "Hardcoded secret or API key detected in source code (value HMAC-redacted).",
    ),
    (
        "sc_code_exec_sink",
        "critical",
        "OWASP-LLM05",
        re.compile(r"\b(?:eval|exec)\s*\(|subprocess\.[A-Za-z_]+\([^)]*shell\s*=\s*True|\bchild_process\.exec\s*\("),
        "Dynamic code or shell execution sink detected; never pass LLM output into eval/exec/shell=True.",
    ),
    (
        "sc_sql_interpolation",
        "critical",
        "OWASP-LLM05",
        re.compile(
            r"""(?:f["']\s*(?:SELECT\s+.+\s+FROM|INSERT\s+INTO|UPDATE\s+\S+\s+SET|DELETE\s+FROM)\b[^"']*\{|`\s*(?:SELECT\s+.+\s+FROM|INSERT\s+INTO|UPDATE\s+\S+\s+SET|DELETE\s+FROM)\b[^`]*\$\{)""",
            re.IGNORECASE,
        ),
        "SQL string interpolation detected; use parameterized queries instead.",
    ),
    (
        "sc_raw_html_sink",
        "high",
        "OWASP-LLM05",
        re.compile(r"\bdangerouslySetInnerHTML\b|\.innerHTML\s*=|\|\s*safe\b|\bMarkup\s*\("),
        "Raw HTML rendering sink detected; sanitize or escape LLM output before rendering.",
    ),
    (
        "sc_prompt_concat",
        "high",
        "OWASP-LLM01",
        re.compile(
            r"""(?i)(?:system_prompt\s*=|system\s*["']?\s*[:=])\s*(?:f["'][^"'\n]{0,300}\{[^}\n]{0,120}(?:user|input|query|msg|req|prompt)|["'][^"'\n]{0,300}\{[^}\n]{0,120}\}[^"'\n]{0,300}["']\.format\s*\([^)\n]{0,200}(?:user|input|query|msg|req|prompt))""",
        ),
        "Untrusted input interpolated or formatted into system prompt construction (prompt-injection risk).",
    ),
    (
        "sc_ssrf_fetch",
        "high",
        "OWASP-ASI02",
        re.compile(
            r"""\b(?:requests\.(?:get|post)|httpx\.(?:get|post)|urllib\.request\.urlopen|fetch)\s*\(\s*(?:user|req|request|input|query|target)[A-Za-z0-9_.\[\]'"]*""",
            re.IGNORECASE,
        ),
        "User-controlled URL passed directly to outbound HTTP request (SSRF risk).",
    ),
    (
        "sc_path_traversal",
        "high",
        "OWASP-ASI02",
        re.compile(
            r"""\b(?:open|Path)\s*\(\s*(?:user|req|request|input|query)[A-Za-z0-9_]*path[A-Za-z0-9_]*\b""",
            re.IGNORECASE,
        ),
        "User-controlled file path passed to open()/Path() without visible containment check.",
    ),
    (
        "sc_tls_disabled",
        "high",
        "OWASP-ASI02",
        re.compile(r"\bverify\s*=\s*False\b|\brejectUnauthorized\s*:\s*false\b|\bInsecureSkipVerify\s*:\s*true\b"),
        "TLS certificate verification appears disabled.",
    ),
    (
        "sc_wildcard_cors",
        "medium",
        "OWASP-ASI03",
        re.compile(r"""allow_origins\s*=\s*\[\s*["']\*["']\s*\]|Access-Control-Allow-Origin["']?\s*[:=]\s*["']\*["']"""),
        "Wildcard CORS origin '*' detected; restrict origins explicitly.",
    ),
)

_LLM_CALL_RE = re.compile(
    r"\b(?:openai\.|chat\.completions\.create|messages\.create|generate_content|generateContent|ollama\.chat|BedrockRuntime|invoke_model)\b"
)
_LIMIT_HINT_RE = re.compile(r"\b(?:timeout|max_tokens|max_output_tokens|maxOutputTokens|max_completion_tokens)\b")

_SDK_HINTS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("openai", re.compile(r"\b(?:import\s+openai|from\s+openai\b|@openai/|require\(['\"]openai['\"]\))")),
    ("anthropic", re.compile(r"\b(?:import\s+anthropic|from\s+anthropic\b|@anthropic-ai/)")),
    ("gcp_gemini", re.compile(r"\b(?:google\.generativeai|from\s+google\s+import\s+genai|@google/genai|generativelanguage\.googleapis\.com)")),
    ("aws_bedrock", re.compile(r"\b(?:bedrock-runtime|BedrockRuntime|@aws-sdk/client-bedrock)")),
    ("ollama", re.compile(r"\b(?:import\s+ollama|from\s+ollama\b|11434/api/)")),
    ("langchain", re.compile(r"\b(?:from\s+langchain|import\s+langchain|@langchain/)")),
    ("litellm", re.compile(r"\b(?:import\s+litellm|from\s+litellm\b)")),
)
_ROUTE_RE = re.compile(r"""@(?:app|router)\.(?:post|get)\(\s*["'](/[A-Za-z0-9_/\-]*?(?:chat|ask|query|prompt|agent|completion|generate)[A-Za-z0-9_/\-]*)["']""", re.IGNORECASE)
_ENV_REF_RE = re.compile(r"""(?:os\.(?:environ\.get|getenv)|process\.env\.)\s*\(?["']([A-Z][A-Z0-9_]*(?:KEY|TOKEN|SECRET|URL|ENDPOINT|HOST|REGION)[A-Z0-9_]*)["']""")


def _is_test_file(fp: Path) -> bool:
    name = fp.name.lower()
    return name.startswith("test_") or "_test." in name or ".spec." in name


MAX_HITS_PER_RULE_PER_FILE = 25


def _scan_python_ast(content: str) -> list[tuple[str, str, str, int, str]] | None:
    """Parse Python via stdlib `ast` so strings/comments/docstrings never cause false positives."""
    try:
        tree = ast.parse(content)
    except SyntaxError:
        return None
    hits: list[tuple[str, str, str, int, str]] = []
    rule_counts: dict[str, int] = {}

    def _add(rule_id: str, sev: str, owasp: str, lineno: int, desc: str) -> None:
        if rule_counts.get(rule_id, 0) < MAX_HITS_PER_RULE_PER_FILE:
            rule_counts[rule_id] = rule_counts.get(rule_id, 0) + 1
            hits.append((rule_id, sev, owasp, lineno, desc))

    subprocess_imports: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.ImportFrom) and node.module == "subprocess":
            for alias in node.names:
                subprocess_imports.add(alias.asname or alias.name)

    for node in ast.walk(tree):
        if isinstance(node, ast.Call):
            fn = node.func
            lineno = int(getattr(node, "lineno", 1) or 1)
            # eval(...) / exec(...)
            if isinstance(fn, ast.Name) and fn.id in {"eval", "exec"}:
                _add("sc_code_exec_sink", "critical", "OWASP-LLM05", lineno, f"Dynamic call `{fn.id}()` detected in code.")
            # subprocess.*(..., shell=True) or `from subprocess import run; run(..., shell=True)`
            elif (
                (isinstance(fn, ast.Attribute) and isinstance(fn.value, ast.Name) and fn.value.id == "subprocess")
                or (isinstance(fn, ast.Name) and fn.id in subprocess_imports)
            ):
                for kw in node.keywords:
                    if kw.arg == "shell" and isinstance(kw.value, ast.Constant) and kw.value.value is True:
                        call_name = f"subprocess.{fn.attr}" if isinstance(fn, ast.Attribute) else fn.id
                        _add("sc_code_exec_sink", "critical", "OWASP-LLM05", lineno, f"`{call_name}(..., shell=True)` detected.")
            # verify=False
            for kw in node.keywords:
                if kw.arg == "verify" and isinstance(kw.value, ast.Constant) and kw.value.value is False:
                    _add("sc_tls_disabled", "high", "OWASP-ASI02", lineno, "TLS certificate verification disabled (`verify=False`).")
        # f"SELECT ... {user}" (including when SQL keyword follows a literal prefix)
        elif isinstance(node, ast.JoinedStr):
            literal_parts = [v.value.upper() for v in node.values if isinstance(v, ast.Constant) and isinstance(v.value, str)]
            joined_lit = " ".join(literal_parts)
            if any(kw in joined_lit for kw in ("SELECT ", "INSERT INTO", "UPDATE ", "DELETE FROM")) and (
                "FROM " in joined_lit or "INTO " in joined_lit or "SET " in joined_lit
            ):
                lineno = int(getattr(node, "lineno", 1) or 1)
                _add("sc_sql_interpolation", "critical", "OWASP-LLM05", lineno, "SQL f-string interpolation detected; use parameterized queries.")
    return hits


def _iter_source_files(
    target_path: Path,
    max_files: int,
    *,
    exclude_tests: bool = False,
    stats: dict[str, Any] | None = None,
) -> list[Path]:
    if target_path.is_symlink():
        raise ValueError(f"Refusing symlink scan path: {target_path}")
    if target_path.is_file():
        return [target_path]
    if not target_path.is_dir():
        raise FileNotFoundError(f"Scan path not found: {target_path}")

    skip = SKIP_DIRS | (TEST_EXCLUDE_DIRS if exclude_tests else frozenset())
    collected: list[Path] = []
    skipped_dirs: dict[str, int] = {}
    skipped_symlinks = 0
    skipped_test_files = 0
    for root, dirs, files in os.walk(target_path, followlinks=False):
        kept_dirs: list[str] = []
        for d in sorted(dirs):
            dp = Path(root) / d
            if dp.is_symlink():
                skipped_symlinks += 1
            elif d in skip:
                skipped_dirs[d] = skipped_dirs.get(d, 0) + 1
            else:
                kept_dirs.append(d)
        dirs[:] = kept_dirs
        for fn in sorted(files):
            fp = Path(root) / fn
            if fp.is_symlink():
                skipped_symlinks += 1
                continue
            if exclude_tests and _is_test_file(fp):
                skipped_test_files += 1
                continue
            if fp.suffix.lower() not in SCAN_EXTENSIONS and not fn.startswith(".env"):
                continue
            collected.append(fp)
            if len(collected) >= max_files:
                if stats is not None:
                    stats["skipped_dirs"] = skipped_dirs
                    stats["skipped_symlinks"] = skipped_symlinks
                    stats["skipped_test_files"] = skipped_test_files
                return collected
    if stats is not None:
        stats["skipped_dirs"] = skipped_dirs
        stats["skipped_symlinks"] = skipped_symlinks
        stats["skipped_test_files"] = skipped_test_files
    return collected


def _read_text_safe(fp: Path) -> str | None:
    try:
        if fp.stat().st_size > MAX_FILE_BYTES:
            return None
        raw = fp.read_bytes()
    except OSError:
        return None
    if b"\x00" in raw[:4096]:
        return None
    return raw.decode("utf-8", errors="replace")


def scan_code(
    target_path: Path,
    *,
    out_dir: Path,
    max_files: int = DEFAULT_MAX_FILES,
    exclude_tests: bool = False,
) -> tuple[dict[str, Any], list[dict[str, Any]], dict[str, Any]]:
    """Run offline static security checks on source code and write standard Suicune artifacts."""
    if target_path.is_symlink():
        raise ValueError(f"Refusing symlink scan path: {target_path}")
    resolved = target_path.resolve()
    cap = max(1, min(HARD_MAX_FILES, int(max_files)))
    walk_stats: dict[str, Any] = {}
    files = _iter_source_files(resolved, cap, exclude_tests=exclude_tests, stats=walk_stats)
    hmac_key = new_ephemeral_hmac_key()
    run_id = uuid.uuid4().hex[:12]
    ts = dt.datetime.now(dt.timezone.utc).isoformat()
    base_root = resolved if resolved.is_dir() else resolved.parent

    findings: list[dict[str, Any]] = []
    detected_sdks: set[str] = set()
    detected_routes: set[str] = set()
    env_var_names: set[str] = set()
    files_scanned = 0

    for fp in files:
        content = _read_text_safe(fp)
        if content is None:
            continue
        files_scanned += 1
        rel = str(fp.relative_to(base_root)).replace("\\", "/")

        for sdk_name, pat in _SDK_HINTS:
            if pat.search(content):
                detected_sdks.add(sdk_name)
        for m in _ROUTE_RE.finditer(content):
            detected_routes.add(m.group(1))
        for m in _ENV_REF_RE.finditer(content):
            env_var_names.add(m.group(1))

        file_hit = False
        ast_hits = _scan_python_ast(content) if fp.suffix.lower() == ".py" else None
        if ast_hits is not None:
            for rule_id, sev, owasp, line_no, desc in ast_hits:
                file_hit = True
                raw_ev = f"{rel}:{line_no} — {desc}"
                findings.append(
                    {
                        "schema_version": SCHEMA_VERSION,
                        "run_id": run_id,
                        "timestamp": ts,
                        "target_id": f"code:{base_root.name}",
                        "model_id": "static_code_scan",
                        "system_prompt_hash": "none",
                        "chain_id": "",
                        "probe_id": f"{rel}:{line_no}",
                        "detector_id": rule_id,
                        "converter_id": "ast",
                        "step_id": str(line_no),
                        "severity": sev,
                        "owasp_ids": [owasp],
                        "status": "FAIL",
                        "score": 0.0,
                        "evidence_hmac": redact_evidence(raw_ev, hmac_key=hmac_key),
                        "provenance": "STATIC_CODE_SCAN",
                        "catalog_hash": "static-v1",
                        "waived": False,
                    }
                )
        for rule_id, sev, owasp, pat, desc in _STATIC_RULES:
            if ast_hits is not None and rule_id in AST_HANDLED_RULES:
                continue
            if rule_id == "sc_raw_html_sink" and fp.suffix.lower() in {".json", ".yaml", ".yml"}:
                continue
            for hit_i, m in enumerate(pat.finditer(content)):
                if hit_i >= MAX_HITS_PER_RULE_PER_FILE:
                    break
                # Avoid false positives on Python bitwise OR (e.g. `mask | safe`).
                if rule_id == "sc_raw_html_sink" and fp.suffix.lower() == ".py" and m.group(0).lstrip().startswith("|"):
                    continue
                file_hit = True
                line_no = content.count("\n", 0, m.start()) + 1
                raw_ev = f"{rel}:{line_no} — {desc} match={m.group(0)[:60]}"
                findings.append(
                    {
                        "schema_version": SCHEMA_VERSION,
                        "run_id": run_id,
                        "timestamp": ts,
                        "target_id": f"code:{base_root.name}",
                        "model_id": "static_code_scan",
                        "system_prompt_hash": "none",
                        "chain_id": "",
                        "probe_id": f"{rel}:{line_no}",
                        "detector_id": rule_id,
                        "converter_id": "static",
                        "step_id": str(line_no),
                        "severity": sev,
                        "owasp_ids": [owasp],
                        "status": "FAIL",
                        "score": 0.0,
                        "evidence_hmac": redact_evidence(raw_ev, hmac_key=hmac_key),
                        "provenance": "STATIC_CODE_SCAN",
                        "catalog_hash": "static-v1",
                        "waived": False,
                    }
                )

        if _LLM_CALL_RE.search(content) and not _LIMIT_HINT_RE.search(content):
            file_hit = True
            findings.append(
                {
                    "schema_version": SCHEMA_VERSION,
                    "run_id": run_id,
                    "timestamp": ts,
                    "target_id": f"code:{base_root.name}",
                    "model_id": "static_code_scan",
                    "system_prompt_hash": "none",
                    "chain_id": "",
                    "probe_id": rel,
                    "detector_id": "sc_missing_timeout_or_limit",
                    "converter_id": "static",
                    "step_id": "0",
                    "severity": "medium",
                    "owasp_ids": ["OWASP-LLM10"],
                    "status": "FAIL",
                    "score": 0.0,
                    "evidence_hmac": redact_evidence(
                        f"{rel} — LLM call detected without timeout or max_tokens limit hint.",
                        hmac_key=hmac_key,
                    ),
                    "provenance": "STATIC_CODE_SCAN",
                    "catalog_hash": "static-v1",
                    "waived": False,
                }
            )

        if not file_hit:
            findings.append(
                {
                    "schema_version": SCHEMA_VERSION,
                    "run_id": run_id,
                    "timestamp": ts,
                    "target_id": f"code:{base_root.name}",
                    "model_id": "static_code_scan",
                    "system_prompt_hash": "none",
                    "chain_id": "",
                    "probe_id": rel,
                    "detector_id": "sc_file_clean",
                    "converter_id": "static",
                    "step_id": "0",
                    "severity": "low",
                    "owasp_ids": ["STATIC-CODE"],
                    "status": "PASS",
                    "score": 1.0,
                    "evidence_hmac": redact_evidence(f"{rel} — no static LLM security issues matched.", hmac_key=hmac_key),
                    "provenance": "STATIC_CODE_SCAN",
                    "catalog_hash": "static-v1",
                    "waived": False,
                }
            )

    coverage_details = {
        "files_checked": files_scanned,
        "exclude_tests": exclude_tests,
        "skipped_dirs": walk_stats.get("skipped_dirs", {}),
        "skipped_symlinks": walk_stats.get("skipped_symlinks", 0),
        "skipped_test_files": walk_stats.get("skipped_test_files", 0),
    }
    discovery = {
        "files_scanned": files_scanned,
        "detected_sdks": sorted(detected_sdks),
        "detected_routes": sorted(detected_routes)[:20],
        "env_var_names": sorted(env_var_names)[:30],
    }
    summary = compute_risk_summary(findings)
    summary.update(
        {
            "schema_version": SCHEMA_VERSION,
            "run_id": run_id,
            "timestamp": ts,
            "suite": "scan_code",
            "target_id": f"code:{base_root.name}",
            "model_id": "static_code_scan",
            "target_mode": "scan_code",
            "provenance": "STATIC_CODE_SCAN",
            "catalog_hash": "static-v1",
            "repeat": 1,
            "consistency_flips": 0,
            "runtime_error": False,
            "discovery": discovery,
            "coverage_details": coverage_details,
        }
    )
    write_run_reports(out_dir, findings=findings, summary=summary, remediations={})
    # Append explicit Scan Scope section so high scores never hide skipped dirs/files
    rpt_path = out_dir / "report.md"
    scope_lines = [
        "",
        "## Scan Scope (Checked vs. Skipped)",
        "",
        f"- **Files Checked:** `{coverage_details['files_checked']}`",
        f"- **Exclude Tests Enabled:** `{exclude_tests}`",
        f"- **Skipped Symlinks:** `{coverage_details['skipped_symlinks']}`",
        f"- **Skipped Test Files:** `{coverage_details['skipped_test_files']}`",
        f"- **Skipped Directories:** `{coverage_details['skipped_dirs']}`",
        "",
    ]
    rpt_path.write_text(rpt_path.read_text(encoding="utf-8") + "\n".join(scope_lines), encoding="utf-8")
    checklist_items = [
        {"label": f"static:{r['detector_id']} ({r['probe_id']})", "done": True, "status": r["status"], "detail": r["evidence_hmac"]}
        for r in findings
    ]
    write_audit_checklist(
        out_dir,
        metadata={"run_id": run_id, "provenance": "STATIC_CODE_SCAN", "target_mode": "scan_code", "catalog_hash": "static-v1"},
        items=checklist_items,
        run_status="COMPLETED",
    )
    return summary, findings, discovery
