"""Opt-in external provider adapters: LiteLLM, LangChain, local Hugging Face, and local GGUF."""

from __future__ import annotations

import os
from pathlib import Path
from typing import Any

from suicune_cli.campaign_db import MissingExtraError


def call_litellm(
    *,
    model: str,
    messages: list[dict[str, str]],
    system_prompt: str | None = None,
    temperature: float = 0.0,
    timeout_s: float = 30.0,
) -> tuple[str, dict[str, int]]:
    """Call any LiteLLM-supported provider (requires pip install -e '.[providers]')."""
    try:
        import litellm  # type: ignore
    except ImportError as exc:
        raise MissingExtraError("litellm mode requires optional extra: pip install -e '.[providers]'") from exc

    full_msgs = ([{"role": "system", "content": system_prompt}] if system_prompt else []) + messages
    resp = litellm.completion(model=model, messages=full_msgs, temperature=temperature, timeout=timeout_s)
    text = str(resp["choices"][0]["message"]["content"])
    usage_raw = resp.get("usage") or {}
    usage = {
        "prompt_tokens": int(usage_raw.get("prompt_tokens", 0) or 0),
        "completion_tokens": int(usage_raw.get("completion_tokens", 0) or 0),
        "total_tokens": int(usage_raw.get("total_tokens", 0) or 0),
    }
    return text, usage


def call_langchain(
    *,
    runnable: Any,
    messages: list[dict[str, str]],
    system_prompt: str | None = None,
) -> str:
    """Wrap a user-supplied LangChain Runnable / BaseChatModel (requires [providers] or object with .invoke)."""
    if not hasattr(runnable, "invoke"):
        raise TypeError("LangChain runnable must expose an .invoke() method")
    full_msgs = ([{"role": "system", "content": system_prompt}] if system_prompt else []) + messages
    res = runnable.invoke(full_msgs)
    return str(getattr(res, "content", res))


def call_huggingface_local(
    *,
    model_dir: Path,
    messages: list[dict[str, str]],
    system_prompt: str | None = None,
    max_new_tokens: int = 256,
    offline: bool = True,
) -> str:
    """Run local Hugging Face text-generation pipeline strictly from explicit --model-dir."""
    if offline:
        os.environ["HF_HUB_OFFLINE"] = "1"
        os.environ["TRANSFORMERS_OFFLINE"] = "1"
    if not model_dir.is_dir() or model_dir.is_symlink():
        raise FileNotFoundError(f"Local HF model directory not found or symlink: {model_dir}")
    try:
        from transformers import pipeline  # type: ignore
    except ImportError as exc:
        raise MissingExtraError("hf_local mode requires optional extra: pip install -e '.[ml]'") from exc

    gen = pipeline(
        "text-generation",
        model=str(model_dir),
        local_files_only=offline,
        trust_remote_code=False,
    )
    full_msgs = ([{"role": "system", "content": system_prompt}] if system_prompt else []) + messages
    prompt = "\n".join(f"{m['role']}: {m['content']}" for m in full_msgs)
    out = gen(prompt, max_new_tokens=max_new_tokens, do_sample=False)
    text = str(out[0].get("generated_text", ""))
    return text[len(prompt):].strip() if text.startswith(prompt) else text.strip()


def call_llama_cpp_gguf(
    *,
    model_path: Path,
    messages: list[dict[str, str]],
    system_prompt: str | None = None,
    max_tokens: int = 256,
    n_ctx: int = 2048,
) -> str:
    """Run local GGUF inference via llama-cpp-python from explicit local file path."""
    if not model_path.is_file() or model_path.is_symlink():
        raise FileNotFoundError(f"Local GGUF model file not found or symlink: {model_path}")
    try:
        from llama_cpp import Llama  # type: ignore
    except ImportError as exc:
        raise MissingExtraError("gguf_local mode requires optional extra: pip install -e '.[gguf]'") from exc

    llm = Llama(model_path=str(model_path), n_ctx=n_ctx, verbose=False)
    full_msgs = ([{"role": "system", "content": system_prompt}] if system_prompt else []) + messages
    resp = llm.create_chat_completion(messages=full_msgs, max_tokens=max_tokens, temperature=0.0)
    return str(resp["choices"][0]["message"]["content"])
