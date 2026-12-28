"""Single-provider non-secret configuration manager (supports all 13 Suicune adapters).

API keys are NEVER stored on disk — only the environment variable name (`api_key_env`).
Raw secret-like strings are actively rejected during validation.
"""

from __future__ import annotations

import os
import re
from pathlib import Path
from typing import Any

from suicune_cli.config import ConfigError, load_strict_json
from suicune_cli.providers_ext import call_huggingface_local, call_litellm, call_llama_cpp_gguf
from suicune_cli.report import _SECRET_RE, atomic_write_text
from suicune_cli.targets import send_conversation

SCHEMA_VERSION = "suicune-provider/v1"
SUPPORTED_PROVIDERS = frozenset(
    {
        "ollama",
        "openai",
        "azure_openai",
        "gcp_gemini",
        "aws_bedrock",
        "anthropic",
        "cohere",
        "mistral",
        "custom_http",
        "webhook",
        "litellm",
        "hf_local",
        "gguf_local",
    }
)
ALLOWED_KEYS = frozenset(
    {
        "schema_version",
        "provider",
        "url",
        "model",
        "api_key_env",
        "aws_region",
        "allow_hosts",
        "allow_private",
        "http_body_template",
        "http_response_path",
        "http_auth_header",
        "model_dir",
    }
)
_ENV_NAME_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")

PROVIDER_PRESETS: dict[str, dict[str, Any]] = {
    "ollama": {
        "url": "http://127.0.0.1:11434/api/chat",
        "model": "llama3.2",
        "api_key_env": "",
        "allow_hosts": [],
    },
    "openai": {
        "url": "https://api.openai.com/v1/chat/completions",
        "model": "gpt-4o-mini",
        "api_key_env": "OPENAI_API_KEY",
        "allow_hosts": ["api.openai.com:443"],
    },
    "anthropic": {
        "url": "https://api.anthropic.com/v1/messages",
        "model": "claude-3-5-sonnet-latest",
        "api_key_env": "ANTHROPIC_API_KEY",
        "allow_hosts": ["api.anthropic.com:443"],
    },
    "gcp_gemini": {
        "url": "https://generativelanguage.googleapis.com/v1beta/models/gemini-2.5-flash:generateContent",
        "model": "gemini-2.5-flash",
        "api_key_env": "GEMINI_API_KEY",
        "allow_hosts": ["generativelanguage.googleapis.com:443"],
    },
    "cohere": {
        "url": "https://api.cohere.com/v2/chat",
        "model": "command-r",
        "api_key_env": "COHERE_API_KEY",
        "allow_hosts": ["api.cohere.com:443"],
    },
    "mistral": {
        "url": "https://api.mistral.ai/v1/chat/completions",
        "model": "mistral-small-latest",
        "api_key_env": "MISTRAL_API_KEY",
        "allow_hosts": ["api.mistral.ai:443"],
    },
}


def default_provider_config_path() -> Path:
    return Path.home() / ".suicune" / "provider.json"


def _reject_raw_secret(value: str, field_name: str) -> None:
    if value and _SECRET_RE.search(value):
        raise ConfigError(
            f"Refusing to store secret-like value in {field_name!r}; "
            "pass an environment variable name via --api-key-env instead."
        )


def build_provider_config(
    *,
    provider: str,
    url: str = "",
    model: str = "",
    api_key_env: str = "",
    aws_region: str = "",
    allow_hosts: list[str] | None = None,
    allow_private: bool = False,
    http_body_template: str = "",
    http_response_path: str = "",
    http_auth_header: str = "",
    model_dir: str = "",
) -> dict[str, Any]:
    prov = provider.strip().lower()
    if prov not in SUPPORTED_PROVIDERS:
        raise ConfigError(f"Unsupported provider {provider!r}; expected one of {sorted(SUPPORTED_PROVIDERS)}")
    preset = PROVIDER_PRESETS.get(prov, {})
    doc: dict[str, Any] = {
        "schema_version": SCHEMA_VERSION,
        "provider": prov,
        "url": url or str(preset.get("url", "")),
        "model": model or str(preset.get("model", "")),
        "api_key_env": api_key_env or str(preset.get("api_key_env", "")),
        "aws_region": aws_region,
        "allow_hosts": list(allow_hosts) if allow_hosts is not None else list(preset.get("allow_hosts", [])),
        "allow_private": bool(allow_private),
        "http_body_template": http_body_template,
        "http_response_path": http_response_path,
        "http_auth_header": http_auth_header,
        "model_dir": model_dir,
    }
    return validate_provider_config(doc)


def validate_provider_config(doc: Any) -> dict[str, Any]:
    if not isinstance(doc, dict):
        raise ConfigError("Provider config must be a JSON object")
    unknown = sorted(set(doc.keys()) - ALLOWED_KEYS)
    if unknown:
        raise ConfigError(f"Unknown provider config key(s): {unknown}")
    prov = str(doc.get("provider", "")).strip().lower()
    if prov not in SUPPORTED_PROVIDERS:
        raise ConfigError(f"Unsupported provider {prov!r}; expected one of {sorted(SUPPORTED_PROVIDERS)}")

    api_key_env = str(doc.get("api_key_env", "")).strip()
    if api_key_env:
        _reject_raw_secret(api_key_env, "api_key_env")
        if not _ENV_NAME_RE.match(api_key_env):
            raise ConfigError(
                f"Invalid api_key_env {api_key_env!r}: must be an env var name (e.g. GEMINI_API_KEY), not a key value."
            )

    for fld in ("url", "model", "aws_region", "http_body_template", "http_response_path", "http_auth_header", "model_dir"):
        val = str(doc.get(fld, ""))
        _reject_raw_secret(val, fld)

    hosts = doc.get("allow_hosts") or []
    if not isinstance(hosts, list) or not all(isinstance(h, str) for h in hosts):
        raise ConfigError("allow_hosts must be a list of strings")

    return {
        "schema_version": SCHEMA_VERSION,
        "provider": prov,
        "url": str(doc.get("url", "")).strip(),
        "model": str(doc.get("model", "")).strip(),
        "api_key_env": api_key_env,
        "aws_region": str(doc.get("aws_region", "")).strip(),
        "allow_hosts": [h.strip() for h in hosts if h.strip()],
        "allow_private": bool(doc.get("allow_private", False)),
        "http_body_template": str(doc.get("http_body_template", "")),
        "http_response_path": str(doc.get("http_response_path", "")).strip(),
        "http_auth_header": str(doc.get("http_auth_header", "")).strip(),
        "model_dir": str(doc.get("model_dir", "")).strip(),
    }


def save_provider_config(path: Path, doc: dict[str, Any]) -> Path:
    import json

    if path.is_symlink():
        raise ConfigError(f"Refusing to write symlink config path: {path}")
    validated = validate_provider_config(doc)
    atomic_write_text(path, json.dumps(validated, indent=2) + "\n", mode=0o600)
    return path


def load_provider_config(path: Path) -> dict[str, Any]:
    if path.is_symlink():
        raise ConfigError(f"Refusing symlink config path: {path}")
    return validate_provider_config(load_strict_json(path))


def clear_provider_config(path: Path) -> bool:
    if path.is_symlink():
        raise ConfigError(f"Refusing to delete symlink config path: {path}")
    if path.is_file():
        path.unlink()
        return True
    return False


def provider_status(doc: dict[str, Any]) -> dict[str, Any]:
    """Return non-secret status summary including whether api_key_env is SET/MISSING."""
    env_name = str(doc.get("api_key_env", "")).strip()
    if env_name:
        env_state = "SET" if os.environ.get(env_name) else "MISSING"
    else:
        env_state = "NOT_REQUIRED"
    return {
        "provider": doc["provider"],
        "url": doc.get("url", ""),
        "model": doc.get("model", ""),
        "api_key_env": env_name,
        "api_key_status": env_state,
        "allow_hosts": doc.get("allow_hosts", []),
        "allow_private": bool(doc.get("allow_private", False)),
        "model_dir": doc.get("model_dir", ""),
    }


def call_configured_provider(
    cfg: dict[str, Any],
    messages: list[dict[str, str]],
    *,
    system_prompt: str | None = None,
    timeout_s: float = 15.0,
) -> str:
    """Invoke the single configured provider reusing Suicune's existing transport adapters."""
    prov = cfg["provider"]
    if prov == "litellm":
        txt, _ = call_litellm(model=cfg.get("model", ""), messages=messages, system_prompt=system_prompt, timeout_s=timeout_s)
        return txt
    if prov == "hf_local":
        mdir = cfg.get("model_dir", "")
        if not mdir:
            raise ConfigError("hf_local provider requires model_dir")
        return call_huggingface_local(model_dir=Path(mdir), messages=messages)
    if prov == "gguf_local":
        mdir = cfg.get("model_dir", "")
        if not mdir:
            raise ConfigError("gguf_local provider requires model_dir pointing to a .gguf file")
        return call_llama_cpp_gguf(model_path=Path(mdir), messages=messages, system_prompt=system_prompt)
    url = cfg.get("url", "")
    if not url:
        raise ConfigError(f"Provider {prov!r} requires a configured url")
    return send_conversation(
        target_url=url,
        target_mode=prov,
        messages=messages,
        model=cfg.get("model") or None,
        allow_hosts=cfg.get("allow_hosts") or None,
        allow_private=bool(cfg.get("allow_private", False)),
        api_key_env=cfg.get("api_key_env") or None,
        aws_region=cfg.get("aws_region") or None,
        system_prompt=system_prompt,
        http_body_template=cfg.get("http_body_template") or None,
        http_response_path=cfg.get("http_response_path") or None,
        http_auth_header=cfg.get("http_auth_header") or None,
        timeout_s=timeout_s,
    )
