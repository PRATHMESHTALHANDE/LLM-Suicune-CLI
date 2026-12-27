"""Offline environment checker (`doctor`) & explicit opt-in extra setup (`setup`).

Strictly pure stdlib (zero required external dependencies, zero hidden downloads).
`setup` is print-only by default and only executes `pip install` when `--install`
is explicitly passed alongside user confirmation (or `--yes`).
"""

from __future__ import annotations

import importlib.util
import os
import shlex
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Any, Callable

from suicune_cli.integrity import verify_manifest

EXTRAS_CATALOG: dict[str, dict[str, Any]] = {
    "yaml": {
        "imports": ["yaml"],
        "summary": "Safe alias-free YAML config loading for `eval`",
        "post_notes": [],
    },
    "tui": {
        "imports": ["rich"],
        "summary": "Formatted terminal output helpers",
        "post_notes": [],
    },
    "server": {
        "imports": ["fastapi", "uvicorn"],
        "summary": "Optional FastAPI HTTP middleware for `guard --serve-loopback`",
        "post_notes": [],
    },
    "providers": {
        "imports": ["litellm", "huggingface_hub", "langchain_core"],
        "summary": "LiteLLM, Hugging Face Hub, and LangChain Core adapters",
        "post_notes": [],
    },
    "gguf": {
        "imports": ["llama_cpp"],
        "summary": "Local GGUF inference via llama-cpp-python",
        "post_notes": ["Supply an explicit local .gguf file via --model-dir (no auto-downloads)."],
    },
    "db": {
        "imports": ["sqlalchemy", "alembic"],
        "summary": "PostgreSQL / Azure SQL campaign DB & Alembic migrations",
        "post_notes": [],
    },
    "ml": {
        "imports": ["onnxruntime", "transformers", "presidio_analyzer", "sentence_transformers"],
        "summary": "Offline local ML/ONNX classifiers, Presidio NER, and sentence embeddings",
        "post_notes": [
            "Supply vetted local weights via --model-dir (HF_HUB_OFFLINE=1 enforced; no auto-downloads).",
            "For pure-ONNX classifiers, include tokenizer.json alongside *.onnx and optionally install `tokenizers`.",
        ],
    },
    "multimodal": {
        "imports": ["PIL", "qrcode", "pypdf"],
        "summary": "QR codes, image cards, and PDF text extraction (`convert-mm`)",
        "post_notes": [],
    },
    "browser": {
        "imports": ["playwright", "websockets"],
        "summary": "Playwright headless Chromium and WebSocket chat targets",
        "post_notes": ["After installing, run `playwright install chromium` (or pass --install-browsers)."],
    },
    "vault-encrypted": {
        "imports": ["cryptography", "redis"],
        "summary": "AES-256-GCM persistent SQLite/Redis PII vault",
        "post_notes": ["Set SUICUNE_VAULT_KEY (base64url 32-byte key) before enabling encrypted vault."],
    },
}

VALID_PROFILES = frozenset(EXTRAS_CATALOG.keys()) | {"all"}
EXTERNAL_TOOLS = ("garak", "pyrit", "promptfoo")


def _module_available(module_name: str) -> bool:
    try:
        return importlib.util.find_spec(module_name) is not None
    except (ImportError, ValueError):
        return False


def _inspect_model_dir(model_dir: Path) -> dict[str, Any]:
    if model_dir.is_symlink():
        return {"path": str(model_dir), "valid": False, "reason": "symlink refused"}
    if not model_dir.exists():
        return {"path": str(model_dir), "valid": False, "reason": "path does not exist"}
    if model_dir.is_file():
        return {
            "path": str(model_dir),
            "valid": model_dir.suffix.lower() == ".gguf",
            "kind": "file",
            "gguf": model_dir.suffix.lower() == ".gguf",
        }
    if not model_dir.is_dir():
        return {"path": str(model_dir), "valid": False, "reason": "path is neither a .gguf file nor a directory"}
    onnx_files = sorted(p.name for p in model_dir.glob("*.onnx") if not p.is_symlink())
    gguf_files = sorted(p.name for p in model_dir.glob("*.gguf") if not p.is_symlink())
    return {
        "path": str(model_dir),
        "valid": True,
        "kind": "directory",
        "onnx_files": onnx_files[:10],
        "gguf_files": gguf_files[:10],
        "has_tokenizer_json": (model_dir / "tokenizer.json").is_file() and not (model_dir / "tokenizer.json").is_symlink(),
        "has_config_json": (model_dir / "config.json").is_file() and not (model_dir / "config.json").is_symlink(),
    }


def run_doctor(base_dir: Path, *, model_dir: Path | None = None) -> dict[str, Any]:
    """Run offline, read-only diagnostics covering core, extras, UI build, and external tools."""
    resolved_base = base_dir.resolve()
    ok_manifest, manifest_errs = verify_manifest(resolved_base)
    extras_status: dict[str, dict[str, Any]] = {}
    for name, meta in EXTRAS_CATALOG.items():
        mods = {m: _module_available(m) for m in meta["imports"]}
        extras_status[name] = {
            "installed": all(mods.values()),
            "partial": any(mods.values()) and not all(mods.values()),
            "modules": mods,
            "summary": meta["summary"],
        }

    ui_index = resolved_base / "ui" / "dist" / "index.html"
    ext_tools = {tool: shutil.which(tool) for tool in EXTERNAL_TOOLS}
    report: dict[str, Any] = {
        "python": {
            "version": f"{sys.version_info.major}.{sys.version_info.minor}.{sys.version_info.micro}",
            "supported": sys.version_info >= (3, 10),
            "executable": sys.executable,
            "in_venv": sys.prefix != sys.base_prefix,
        },
        "core": {
            "manifest_ok": ok_manifest,
            "manifest_errors": manifest_errs[:10],
            "ui_dist_built": ui_index.is_file() and not ui_index.is_symlink(),
            "tokenizers_available": _module_available("tokenizers"),
        },
        "extras": extras_status,
        "external_tools": {k: bool(v) for k, v in ext_tools.items()},
    }
    if model_dir is not None:
        report["model_dir"] = _inspect_model_dir(model_dir)
    return report


def format_doctor_text(report: dict[str, Any]) -> str:
    """Format doctor report as a concise plain-text table."""
    py = report["python"]
    core = report["core"]
    lines = [
        "LLM-Suicune-CLI Doctor (offline check)",
        f"  Python:   {py['version']} ({'OK' if py['supported'] else 'NEEDS 3.10+'}) venv={py['in_venv']}",
        f"  Manifest: {'OK' if core['manifest_ok'] else 'MISMATCH'}",
        f"  UI dist:  {'BUILT' if core['ui_dist_built'] else 'NOT BUILT (optional: cd ui && npm install && npm run build)'}",
        f"  ONNX tok: {'installed' if core['tokenizers_available'] else 'missing (optional `tokenizers` for pure-ONNX)'}",
        "",
        "Optional extras (install on demand via `suicune setup <profile>`):",
    ]
    for name, info in report["extras"].items():
        if info["installed"]:
            state = "INSTALLED"
        elif info["partial"]:
            state = "PARTIAL  "
        else:
            state = "missing  "
        missing = [m for m, ok in info["modules"].items() if not ok]
        suffix = f" [missing: {', '.join(missing)}]" if missing and info["partial"] else ""
        lines.append(f"  [{state}] {name:<16} {info['summary']}{suffix}")

    lines.append("")
    lines.append("Optional external tools (for `suicune import`):")
    for tool, present in report["external_tools"].items():
        lines.append(f"  [{'found  ' if present else 'missing'}] {tool}")

    if "model_dir" in report:
        md = report["model_dir"]
        lines.append("")
        lines.append(f"Model path: {md['path']} valid={md['valid']}")
        if md.get("reason"):
            lines.append(f"  reason: {md['reason']}")
        elif md.get("kind") == "directory":
            lines.append(
                f"  onnx={len(md['onnx_files'])} gguf={len(md['gguf_files'])} "
                f"tokenizer.json={md['has_tokenizer_json']} config.json={md['has_config_json']}"
            )
    return "\n".join(lines)


def parse_profile_list(profile: str) -> list[str]:
    """Validate single, comma-separated, or `all` profile strictly against EXTRAS_CATALOG."""
    raw = profile.strip().lower()
    if not raw:
        raise ValueError("Profile cannot be empty.")
    if raw == "all":
        return list(EXTRAS_CATALOG.keys())
    parts = [p.strip() for p in raw.split(",")]
    if any(not p for p in parts):
        raise ValueError(f"Malformed profile list: {profile!r}")
    selected: list[str] = []
    saw_all = False
    for p in parts:
        if p == "all":
            saw_all = True
            continue
        if p not in EXTRAS_CATALOG:
            raise ValueError(
                f"Unknown profile {p!r}; expected one of {sorted(VALID_PROFILES)}"
            )
        if p not in selected:
            selected.append(p)
    return list(EXTRAS_CATALOG.keys()) if saw_all else selected


def _venv_python_path(venv_dir: Path) -> Path:
    return venv_dir / ("Scripts/python.exe" if os.name == "nt" else "bin/python")


def _fmt_cmd(argv: list[str]) -> str:
    if os.name == "nt":
        return subprocess.list2cmdline(argv)
    return shlex.join(argv)


def build_setup_plan(
    profile: str,
    *,
    base_dir: Path,
    venv_dir: Path,
    install_browsers: bool = False,
    allow_system_python: bool = False,
) -> dict[str, Any]:
    """Build an explicit, shell-free argv plan for installing optional extras."""
    selected = parse_profile_list(profile)
    resolved_base = base_dir.resolve()
    if not (resolved_base / "pyproject.toml").is_file():
        raise FileNotFoundError(f"pyproject.toml not found in {resolved_base}")

    if not allow_system_python:
        if venv_dir.is_symlink():
            raise ValueError(f"Refusing symlink --venv path: {venv_dir}")
        # Check relative path components for intermediate symlinks (without flagging OS roots like /var -> /private/var)
        if not venv_dir.is_absolute():
            cur = Path(".")
            for part in venv_dir.parts:
                cur = cur / part
                if cur.is_symlink():
                    raise ValueError(f"Refusing symlink component in --venv path: {cur}")
        if venv_dir.exists() and not venv_dir.is_dir():
            raise ValueError(f"--venv path exists and is not a directory: {venv_dir}")
        target_venv = venv_dir.resolve(strict=False)
        target_py = _venv_python_path(target_venv)
        if target_py.exists() and os.name == "nt" and target_py.is_symlink():
            raise ValueError(f"Refusing symlinked venv python executable: {target_py}")
        if target_py.is_symlink() and os.name != "nt":
            resolved_py = target_py.resolve(strict=False)
            if not resolved_py.is_file() or not resolved_py.name.startswith("python"):
                raise ValueError(f"Refusing suspicious symlinked venv python executable: {target_py}")
        create_venv = not target_py.is_file()
    else:
        target_venv = None
        target_py = Path(sys.executable)
        create_venv = False

    extras_spec = ",".join(selected)
    pkg_arg = f"{resolved_base}[{extras_spec}]"
    steps: list[dict[str, Any]] = []
    if create_venv and target_venv is not None:
        argv_venv = [sys.executable, "-m", "venv", str(target_venv)]
        steps.append({"label": "Create isolated virtual environment", "argv": argv_venv, "command": _fmt_cmd(argv_venv)})

    argv_pip = [str(target_py), "-m", "pip", "install", "-e", pkg_arg]
    steps.append({"label": f"Install optional extra(s): {extras_spec}", "argv": argv_pip, "command": _fmt_cmd(argv_pip)})

    if install_browsers and "browser" in selected:
        argv_pw = [str(target_py), "-m", "playwright", "install", "chromium"]
        steps.append({"label": "Install Playwright Chromium browser", "argv": argv_pw, "command": _fmt_cmd(argv_pw)})

    notes: list[str] = []
    for name in selected:
        notes.extend(EXTRAS_CATALOG[name]["post_notes"])
    if install_browsers and "browser" not in selected:
        notes.append("--install-browsers ignored because 'browser' is not in the selected profile.")

    return {
        "profile": extras_spec,
        "selected_extras": selected,
        "venv_dir": str(target_venv) if target_venv is not None else None,
        "python": str(target_py),
        "isolated_venv": not allow_system_python,
        "steps": steps,
        "post_notes": notes,
    }


def format_setup_plan_text(plan: dict[str, Any], *, will_install: bool = False) -> str:
    mode = "INSTALL" if will_install else "DRY-RUN (print-only; add --install to execute)"
    lines = [
        f"LLM-Suicune-CLI Setup [{mode}]",
        f"  Extras:   {plan['profile']}",
        f"  Target:   {plan['venv_dir'] if plan['isolated_venv'] else 'current Python (--allow-system-python)'}",
        "",
        "Planned commands:",
    ]
    for idx, step in enumerate(plan["steps"], start=1):
        lines.append(f"  {idx}. {step['label']}")
        lines.append(f"     {step['command']}")
    if plan["post_notes"]:
        lines.append("")
        lines.append("Notes:")
        for note in plan["post_notes"]:
            lines.append(f"  - {note}")
    return "\n".join(lines)


def execute_setup_plan(
    plan: dict[str, Any],
    *,
    yes: bool = False,
    json_mode: bool = False,
    confirm_fn: Callable[[str], bool] | None = None,
    runner_fn: Callable[..., Any] = subprocess.run,
) -> int:
    """Execute a validated setup plan strictly via argv (`shell=False`) after confirmation."""
    out = sys.stderr if json_mode else sys.stdout
    if not yes:
        prompt = f"Proceed with installing [{plan['profile']}] into {plan['venv_dir'] or plan['python']}? [y/N]: "
        if confirm_fn is not None:
            approved = bool(confirm_fn(prompt))
        else:
            try:
                ans = input(prompt).strip().lower()
            except EOFError:
                approved = False
            else:
                approved = ans in {"y", "yes"}
        if not approved:
            print("Setup cancelled by user.", file=out)
            return 2

    for step in plan["steps"]:
        print(f"Running: {step['label']}", file=out)
        res = runner_fn(step["argv"], check=False, shell=False)
        rc = int(getattr(res, "returncode", 0))
        if rc != 0:
            print(f"ERROR: step failed with exit code {rc}: {step['label']}", file=sys.stderr)
            return 1
    return 0
