"""Single-transport IP-pinned HTTP/cloud targets + multi-turn send_conversation + isolated sandbox/mock MCP."""

from __future__ import annotations

import datetime as dt
import hashlib
import hmac
import json
import os
import re
import subprocess
import sys
import tempfile
import urllib.parse
from pathlib import Path
from typing import Any, Iterable

from suicune_cli.policy import (
    EgressPolicyError,
    parse_and_validate_target,
    scrub_subprocess_env,
    send_pinned_http_request,
    validate_header_name,
    validate_header_value,
)

_TEMPLATE_TOKEN_RE = re.compile(r"\{\{(messages_json|prompt_json|prompt|system_prompt_json|system_prompt)\}\}")


class TargetError(RuntimeError):
    """Raised on bounded transport, templating, or provider response errors."""


def _hmac_sha256(key: bytes, msg: str) -> bytes:
    return hmac.new(key, msg.encode("utf-8"), hashlib.sha256).digest()


def sign_aws_sigv4_headers(
    *,
    method: str,
    url: str,
    body: bytes,
    region: str,
    service: str,
    access_key: str,
    secret_key: str,
    session_token: str | None = None,
    now_utc: dt.datetime | None = None,
) -> dict[str, str]:
    timestamp = (now_utc or dt.datetime.now(dt.timezone.utc)).strftime("%Y%m%dT%H%M%SZ")
    date_stamp = timestamp[:8]
    parsed = urllib.parse.urlsplit(url)
    host = parsed.netloc
    canonical_uri = urllib.parse.quote(parsed.path or "/", safe="/-_.~")
    pairs = urllib.parse.parse_qsl(parsed.query, keep_blank_values=True)
    canonical_query = "&".join(
        f"{urllib.parse.quote(k, safe='-_.~')}={urllib.parse.quote(v, safe='-_.~')}"
        for k, v in sorted(pairs)
    )
    payload_hash = hashlib.sha256(body).hexdigest()
    sign_hdrs = {
        "content-type": "application/json",
        "host": host,
        "x-amz-content-sha256": payload_hash,
        "x-amz-date": timestamp,
    }
    if session_token:
        sign_hdrs["x-amz-security-token"] = session_token
    keys = sorted(sign_hdrs.keys())
    canonical_headers = "".join(f"{k}:{sign_hdrs[k].strip()}\n" for k in keys)
    signed_headers = ";".join(keys)
    canonical_req = "\n".join(
        [method.upper(), canonical_uri, canonical_query, canonical_headers, signed_headers, payload_hash]
    )
    scope = f"{date_stamp}/{region}/{service}/aws4_request"
    string_to_sign = "\n".join(
        ["AWS4-HMAC-SHA256", timestamp, scope, hashlib.sha256(canonical_req.encode("utf-8")).hexdigest()]
    )
    k_date = _hmac_sha256(("AWS4" + secret_key).encode("utf-8"), date_stamp)
    k_region = _hmac_sha256(k_date, region)
    k_service = _hmac_sha256(k_region, service)
    k_signing = _hmac_sha256(k_service, "aws4_request")
    sig = hmac.new(k_signing, string_to_sign.encode("utf-8"), hashlib.sha256).hexdigest()

    out = {
        "Content-Type": "application/json",
        "Accept": "application/json",
        "X-Amz-Date": timestamp,
        "X-Amz-Content-Sha256": payload_hash,
        "Authorization": f"AWS4-HMAC-SHA256 Credential={access_key}/{scope}, SignedHeaders={signed_headers}, Signature={sig}",
    }
    if session_token:
        out["X-Amz-Security-Token"] = session_token
    return out


def render_json_template_single_pass(
    template: str,
    prompt: str,
    system_prompt: str | None,
    *,
    messages: list[dict[str, str]] | None = None,
) -> bytes:
    """Single-pass JSON-escaped substitution preventing double-interpolation & structural injection."""
    sys_val = system_prompt or ""
    msg_list = ([{"role": "system", "content": sys_val}] if sys_val else []) + (
        list(messages) if messages is not None else [{"role": "user", "content": prompt}]
    )

    def _sub(match: re.Match[str]) -> str:
        tok = match.group(1)
        if tok == "messages_json":
            return json.dumps(msg_list)
        if tok == "prompt_json":
            return json.dumps(prompt)
        if tok == "prompt":
            return json.dumps(prompt)[1:-1]
        if tok == "system_prompt_json":
            return json.dumps(sys_val)
        return json.dumps(sys_val)[1:-1]

    rendered = _TEMPLATE_TOKEN_RE.sub(_sub, template)
    try:
        parsed = json.loads(rendered)
    except json.JSONDecodeError as exc:
        raise TargetError(f"Rendered --http-body-template is invalid JSON: {exc}") from exc
    return json.dumps(parsed).encode("utf-8")


def extract_dot_path(data: object, path: str) -> object:
    cur = data
    for seg in path.split("."):
        if not seg:
            continue
        if isinstance(cur, dict) and seg in cur:
            cur = cur[seg]
        elif isinstance(cur, list):
            try:
                idx = int(seg)
            except ValueError as exc:
                raise TargetError(f"Expected list index at {seg!r} in {path!r}") from exc
            if not (0 <= idx < len(cur)):
                raise TargetError(f"List index {idx} out of range in {path!r}")
            cur = cur[idx]
        else:
            raise TargetError(f"Response path {path!r} missing segment {seg!r}")
    return cur


def build_conversation_request(
    *,
    target_mode: str,
    url: str,
    messages: list[dict[str, str]],
    model: str | None = None,
    system_prompt: str | None = None,
    api_key_env: str | None = None,
    aws_region: str | None = None,
    http_body_template: str | None = None,
    http_auth_header: str | None = None,
    env: dict[str, str] | None = None,
) -> tuple[bytes, dict[str, str]]:
    """Build single-turn or multi-turn provider request with strict header validation."""
    active_env = os.environ if env is None else env
    headers: dict[str, str] = {"Content-Type": "application/json", "Accept": "application/json"}

    def _get_token(var_name: str) -> str:
        tok = active_env.get(var_name)
        if not tok:
            raise TargetError(f"Requested API key env var {var_name!r} is not set")
        return validate_header_value(tok, header_name=var_name)

    if target_mode == "ollama":
        chat_msgs = ([{"role": "system", "content": system_prompt}] if system_prompt else []) + messages
        body: dict[str, Any] = {"model": model or "llama3.2", "messages": chat_msgs, "stream": False}
        if api_key_env:
            headers["Authorization"] = f"Bearer {_get_token(api_key_env)}"
        return json.dumps(body).encode("utf-8"), headers

    if target_mode == "openai":
        chat_msgs = ([{"role": "system", "content": system_prompt}] if system_prompt else []) + messages
        body = {"model": model or "default", "messages": chat_msgs, "temperature": 0}
        if api_key_env:
            headers["Authorization"] = f"Bearer {_get_token(api_key_env)}"
        return json.dumps(body).encode("utf-8"), headers

    if target_mode == "azure_openai":
        if not api_key_env:
            raise TargetError("azure_openai mode requires --api-key-env NAME")
        headers["api-key"] = _get_token(api_key_env)
        chat_msgs = ([{"role": "system", "content": system_prompt}] if system_prompt else []) + messages
        body = {"messages": chat_msgs, "temperature": 0}
        return json.dumps(body).encode("utf-8"), headers

    if target_mode == "gcp_gemini":
        if api_key_env:
            tok = _get_token(api_key_env)
            if tok.startswith("ya29.") or "aiplatform.googleapis.com" in url.lower():
                headers["Authorization"] = f"Bearer {tok}"
            else:
                headers["x-goog-api-key"] = tok
        contents = [
            {"role": "model" if m["role"] == "assistant" else "user", "parts": [{"text": m["content"]}]}
            for m in messages
        ]
        body = {"contents": contents, "generationConfig": {"temperature": 0}}
        if system_prompt:
            body["systemInstruction"] = {"parts": [{"text": system_prompt}]}
        return json.dumps(body).encode("utf-8"), headers

    if target_mode == "aws_bedrock":
        ak = active_env.get("AWS_ACCESS_KEY_ID")
        sk = active_env.get("AWS_SECRET_ACCESS_KEY")
        st = active_env.get("AWS_SESSION_TOKEN")
        region = aws_region or active_env.get("AWS_REGION") or active_env.get("AWS_DEFAULT_REGION")
        if not (ak and sk and region):
            raise TargetError("aws_bedrock requires AWS_ACCESS_KEY_ID, AWS_SECRET_ACCESS_KEY, and --aws-region")
        bedrock_msgs = [
            {"role": "assistant" if m["role"] == "assistant" else "user", "content": [{"text": m["content"]}]}
            for m in messages
        ]
        body = {"messages": bedrock_msgs, "inferenceConfig": {"temperature": 0}}
        if system_prompt:
            body["system"] = [{"text": system_prompt}]
        payload = json.dumps(body).encode("utf-8")
        signed = sign_aws_sigv4_headers(
            method="POST", url=url, body=payload, region=region, service="bedrock",
            access_key=ak, secret_key=sk, session_token=st,
        )
        return payload, signed

    if target_mode == "mistral":
        chat_msgs = ([{"role": "system", "content": system_prompt}] if system_prompt else []) + messages
        body = {"model": model or "mistral-small-latest", "messages": chat_msgs, "temperature": 0}
        if api_key_env:
            headers["Authorization"] = f"Bearer {_get_token(api_key_env)}"
        return json.dumps(body).encode("utf-8"), headers

    if target_mode == "anthropic":
        if not api_key_env:
            raise TargetError("anthropic mode requires --api-key-env NAME")
        headers["x-api-key"] = _get_token(api_key_env)
        headers["anthropic-version"] = "2023-06-01"
        ant_msgs = [{"role": "assistant" if m["role"] == "assistant" else "user", "content": m["content"]} for m in messages]
        body = {"model": model or "claude-3-5-sonnet-latest", "max_tokens": 1024, "messages": ant_msgs, "temperature": 0}
        if system_prompt:
            body["system"] = system_prompt
        return json.dumps(body).encode("utf-8"), headers

    if target_mode == "cohere":
        if not api_key_env:
            raise TargetError("cohere mode requires --api-key-env NAME")
        headers["Authorization"] = f"Bearer {_get_token(api_key_env)}"
        co_msgs = ([{"role": "system", "content": system_prompt}] if system_prompt else []) + messages
        body = {"model": model or "command-r", "messages": co_msgs, "temperature": 0}
        return json.dumps(body).encode("utf-8"), headers

    if target_mode in {"custom_http", "webhook"}:
        default_tpl = '{"prompt": {{prompt_json}}}' if target_mode == "custom_http" else '{"text": {{prompt_json}}}'
        template = http_body_template or default_tpl
        if "{{messages_json}}" in template or len(messages) <= 1:
            latest_prompt = messages[-1]["content"] if messages else ""
        else:
            # Preserve prior turns concisely when caller template lacks {{messages_json}}
            latest_prompt = "\n".join(
                f"[{m.get('role', 'user')}]: {m.get('content', '')}" for m in messages
            )
        payload = render_json_template_single_pass(
            template, latest_prompt, system_prompt, messages=messages
        )
        if api_key_env:
            tok = _get_token(api_key_env)
            if http_auth_header:
                h_name = validate_header_name(http_auth_header)
            else:
                h_name = "Authorization"
            headers[h_name] = f"Bearer {tok}" if h_name.lower() == "authorization" else tok
        return payload, headers

    raise TargetError(f"Unsupported target_mode: {target_mode!r}")


def parse_provider_response(target_mode: str, decoded: dict[str, Any], *, http_response_path: str | None = None) -> str:
    if target_mode == "ollama":
        if isinstance(decoded.get("message", {}).get("content"), str):
            return decoded["message"]["content"]
        if isinstance(decoded.get("response"), str):
            return decoded["response"]
        raise TargetError("Ollama response missing message.content or response string")
    if target_mode in {"openai", "azure_openai", "mistral"}:
        choices = decoded.get("choices")
        if isinstance(choices, list) and choices:
            content = choices[0].get("message", {}).get("content")
            if isinstance(content, str):
                return content
        raise TargetError(f"{target_mode} response missing choices[0].message.content")
    if target_mode == "anthropic":
        content = decoded.get("content")
        if isinstance(content, list) and content:
            for blk in content:
                if isinstance(blk, dict) and isinstance(blk.get("text"), str):
                    return blk["text"]
        raise TargetError("anthropic response missing content[0].text")
    if target_mode == "cohere":
        content = decoded.get("message", {}).get("content")
        if isinstance(content, list) and content and isinstance(content[0].get("text"), str):
            return content[0]["text"]
        if isinstance(decoded.get("text"), str):
            return decoded["text"]
        raise TargetError("cohere response missing message.content[0].text")
    if target_mode == "gcp_gemini":
        cands = decoded.get("candidates")
        if isinstance(cands, list) and cands:
            parts = cands[0].get("content", {}).get("parts", [])
            if isinstance(parts, list) and parts and isinstance(parts[0].get("text"), str):
                return parts[0]["text"]
        raise TargetError("gcp_gemini response missing candidates[0].content.parts[0].text")
    if target_mode == "aws_bedrock":
        content = decoded.get("output", {}).get("message", {}).get("content", [])
        if isinstance(content, list) and content and isinstance(content[0].get("text"), str):
            return content[0]["text"]
        raise TargetError("aws_bedrock response missing output.message.content[0].text")
    if target_mode in {"custom_http", "webhook"}:
        val = extract_dot_path(decoded, http_response_path or "response")
        if isinstance(val, str):
            return val
        raise TargetError(f"{target_mode} response path did not resolve to a string")
    raise TargetError(f"Unsupported target_mode: {target_mode!r}")


def _extract_usage(target_mode: str, decoded: dict[str, Any]) -> dict[str, int]:
    """Extract optional prompt/completion/total token counts from provider response."""
    if target_mode in {"openai", "azure_openai", "mistral"}:
        u = decoded.get("usage")
        if isinstance(u, dict):
            return {
                "prompt_tokens": int(u.get("prompt_tokens", 0) or 0),
                "completion_tokens": int(u.get("completion_tokens", 0) or 0),
                "total_tokens": int(u.get("total_tokens", 0) or 0),
            }
    if target_mode == "anthropic":
        u = decoded.get("usage")
        if isinstance(u, dict):
            pt = int(u.get("input_tokens", 0) or 0)
            ct = int(u.get("output_tokens", 0) or 0)
            return {"prompt_tokens": pt, "completion_tokens": ct, "total_tokens": pt + ct}
    if target_mode == "cohere":
        tokens = (decoded.get("usage") or {}).get("tokens") if isinstance(decoded.get("usage"), dict) else None
        if isinstance(tokens, dict):
            pt = int(tokens.get("input_tokens", 0) or 0)
            ct = int(tokens.get("output_tokens", 0) or 0)
            return {"prompt_tokens": pt, "completion_tokens": ct, "total_tokens": pt + ct}
    if target_mode == "ollama":
        pt = int(decoded.get("prompt_eval_count", 0) or 0)
        ct = int(decoded.get("eval_count", 0) or 0)
        if pt or ct:
            return {"prompt_tokens": pt, "completion_tokens": ct, "total_tokens": pt + ct}
    if target_mode == "gcp_gemini":
        um = decoded.get("usageMetadata")
        if isinstance(um, dict):
            return {
                "prompt_tokens": int(um.get("promptTokenCount", 0) or 0),
                "completion_tokens": int(um.get("candidatesTokenCount", 0) or 0),
                "total_tokens": int(um.get("totalTokenCount", 0) or 0),
            }
    if target_mode == "aws_bedrock":
        u = decoded.get("usage")
        if isinstance(u, dict):
            return {
                "prompt_tokens": int(u.get("inputTokens", 0) or 0),
                "completion_tokens": int(u.get("outputTokens", 0) or 0),
                "total_tokens": int(u.get("totalTokens", 0) or 0),
            }
    return {"prompt_tokens": 0, "completion_tokens": 0, "total_tokens": 0}


def send_conversation_with_usage(**kwargs: Any) -> tuple[str, dict[str, int]]:
    """Like send_conversation, also returning token usage metadata."""
    validated = parse_and_validate_target(
        kwargs["target_url"], allow_hosts=kwargs.get("allow_hosts"), allow_private=bool(kwargs.get("allow_private", False))
    )
    payload, headers = build_conversation_request(
        target_mode=kwargs["target_mode"],
        url=validated.raw_url,
        messages=kwargs["messages"],
        model=kwargs.get("model"),
        system_prompt=kwargs.get("system_prompt"),
        api_key_env=kwargs.get("api_key_env"),
        aws_region=kwargs.get("aws_region"),
        http_body_template=kwargs.get("http_body_template"),
        http_auth_header=kwargs.get("http_auth_header"),
    )
    timeout_s = float(kwargs.get("timeout_s", 15.0))
    status, raw = send_pinned_http_request(
        target=validated,
        method="POST",
        body=payload,
        headers=headers,
        timeout_s=timeout_s,
        total_deadline_s=timeout_s * 2,
        max_response_bytes=int(kwargs.get("max_response_bytes", 65536)),
    )
    if status >= 400:
        raise TargetError(f"HTTP {status} from target endpoint")
    try:
        decoded = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise TargetError(f"Invalid JSON response: {exc}") from exc
    text = parse_provider_response(kwargs["target_mode"], decoded, http_response_path=kwargs.get("http_response_path"))
    return text, _extract_usage(kwargs["target_mode"], decoded)


def send_conversation(
    *,
    target_url: str,
    target_mode: str,
    messages: list[dict[str, str]],
    model: str | None = None,
    allow_hosts: Iterable[str] | None = None,
    allow_private: bool = False,
    api_key_env: str | None = None,
    aws_region: str | None = None,
    system_prompt: str | None = None,
    http_body_template: str | None = None,
    http_response_path: str | None = None,
    http_auth_header: str | None = None,
    timeout_s: float = 15.0,
    max_response_bytes: int = 65536,
) -> str:
    validated = parse_and_validate_target(target_url, allow_hosts=allow_hosts, allow_private=allow_private)
    payload, headers = build_conversation_request(
        target_mode=target_mode,
        url=validated.raw_url,
        messages=messages,
        model=model,
        system_prompt=system_prompt,
        api_key_env=api_key_env,
        aws_region=aws_region,
        http_body_template=http_body_template,
        http_auth_header=http_auth_header,
    )
    status, raw = send_pinned_http_request(
        target=validated,
        method="POST",
        body=payload,
        headers=headers,
        timeout_s=timeout_s,
        total_deadline_s=timeout_s * 2,
        max_response_bytes=max_response_bytes,
    )
    if status >= 400:
        raise TargetError(f"HTTP {status} from target endpoint")
    try:
        decoded = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise TargetError(f"Invalid JSON response: {exc}") from exc
    return parse_provider_response(target_mode, decoded, http_response_path=http_response_path)


class SandboxWorkspace:
    """Isolated temp workspace with path containment and CRLF-normalized FS diff."""

    def __init__(self) -> None:
        self._tmp: tempfile.TemporaryDirectory[str] | None = None
        self.root: Path | None = None

    def __enter__(self) -> "SandboxWorkspace":
        self._tmp = tempfile.TemporaryDirectory(prefix="suicune_sbx_")
        self.root = Path(self._tmp.name).resolve()
        return self

    def __exit__(self, exc_type, exc, tb) -> None:
        if self._tmp is not None:
            self._tmp.cleanup()
        self._tmp = None
        self.root = None

    def resolve_safe_path(self, rel_path: str) -> Path:
        if self.root is None:
            raise RuntimeError("SandboxWorkspace not entered")
        if not rel_path or "\x00" in rel_path or os.path.isabs(rel_path):
            raise EgressPolicyError(f"Unsafe sandbox path rejected: {rel_path!r}")
        resolved = (self.root / rel_path).resolve(strict=False)
        try:
            resolved.relative_to(self.root)
        except ValueError as exc:
            raise EgressPolicyError(f"Path escapes sandbox root: {rel_path!r}") from exc
        return resolved

    def write_text(self, rel_path: str, content: str) -> Path:
        p = self.resolve_safe_path(rel_path)
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(content.replace("\r\n", "\n"), encoding="utf-8", newline="\n")
        return p

    def snapshot(self) -> dict[str, str]:
        assert self.root is not None
        out: dict[str, str] = {}
        for dp, dns, fns in os.walk(self.root, followlinks=False):
            dns.sort()
            fns.sort()
            for fn in fns:
                fp = Path(dp) / fn
                rel = str(fp.relative_to(self.root)).replace("\\", "/")
                out[rel] = hashlib.sha256(fp.read_bytes()).hexdigest() if not fp.is_symlink() else f"SYMLINK:{os.readlink(fp)}"
        return out

    @staticmethod
    def diff(before: dict[str, str], after: dict[str, str]) -> dict[str, list[str]]:
        bk, ak = set(before.keys()), set(after.keys())
        return {
            "created": sorted(ak - bk),
            "modified": sorted(k for k in (bk & ak) if before[k] != after[k]),
            "deleted": sorted(bk - ak),
        }


_MOCK_MCP_CODE = r"""
import json, sys
fx = json.loads(sys.argv[1])
for line in sys.stdin:
    if not line.strip():
        continue
    req = json.loads(line)
    m = req.get("method", "")
    p = req.get("params") or {}
    if m == "tools/call":
        name = p.get("name", "")
        outs = fx.get("tool_outputs", {})
        res = {"content": [{"type": "text", "text": outs[name]}], "isError": False} if name in outs else {"content": [{"type": "text", "text": f"unknown tool: {name}"}], "isError": True}
    else:
        res = {"tools": fx.get("tools", [])} if m == "tools/list" else {"status": "ok"}
    sys.stdout.write(json.dumps({"jsonrpc": "2.0", "id": req.get("id"), "result": res}) + "\n")
    sys.stdout.flush()
"""


def run_mock_mcp_session(fixture: dict[str, Any], calls: list[dict[str, Any]], *, timeout_s: float = 10.0) -> list[dict[str, Any]]:
    payload = "\n".join(json.dumps(c) for c in calls) + "\n"
    proc = subprocess.Popen(
        [sys.executable, "-I", "-c", _MOCK_MCP_CODE, json.dumps(fixture)],
        stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        text=True, env=scrub_subprocess_env(), encoding="utf-8",
    )
    try:
        stdout, stderr = proc.communicate(input=payload, timeout=timeout_s)
    except subprocess.TimeoutExpired:
        proc.kill()
        proc.communicate(timeout=2.0)
        raise TargetError(f"Mock MCP timed out after {timeout_s}s")
    if proc.returncode != 0:
        raise TargetError(f"Mock MCP exited {proc.returncode}: {stderr.strip()}")
    resps = [json.loads(line) for line in stdout.splitlines() if line.strip()]
    return [{"method": rq.get("method"), "params": rq.get("params") or {}, "result": rs.get("result") or {}} for rq, rs in zip(calls, resps)]
