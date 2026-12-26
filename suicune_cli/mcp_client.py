"""Explicit opt-in stdio JSON-RPC MCP client (requires allow_mcp_cmd=True, scrubbed env, strict caps)."""

from __future__ import annotations

import json
import queue
import subprocess
import threading
import time
from typing import Any

from suicune_cli.policy import EgressPolicyError, scrub_subprocess_env

MAX_MCP_LINE_BYTES = 131_072  # 128 KiB


def run_stdio_mcp_session(
    *,
    cmd: list[str],
    calls: list[dict[str, Any]],
    allow_mcp_cmd: bool = False,
    timeout_s: float = 15.0,
    max_calls: int = 16,
    extra_env_allow: list[str] | None = None,
) -> list[dict[str, Any]]:
    """Run bounded JSON-RPC calls against an explicitly permitted local stdio MCP server."""
    if not allow_mcp_cmd:
        raise EgressPolicyError("Live stdio MCP execution blocked; pass explicit --allow-mcp-cmd to permit.")
    if not cmd or not all(isinstance(c, str) and c for c in cmd):
        raise ValueError("MCP command must be a non-empty list of strings")
    if len(calls) > max_calls:
        raise ValueError(f"MCP call batch ({len(calls)}) exceeds max_calls ({max_calls})")

    env = scrub_subprocess_env(extra_allow=extra_env_allow)
    proc = subprocess.Popen(
        cmd,
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
        env=env,
        text=True,
        encoding="utf-8",
        bufsize=1,
        shell=False,
    )
    deadline = time.monotonic() + timeout_s
    trace: list[dict[str, Any]] = []
    try:
        assert proc.stdin is not None and proc.stdout is not None
        for idx, call in enumerate(calls, start=1):
            if time.monotonic() > deadline:
                trace.append({"id": call.get("id", idx), "error": "mcp_session_timeout"})
                break
            req = {
                "jsonrpc": "2.0",
                "id": call.get("id", idx),
                "method": str(call.get("method", "tools/call")),
                "params": call.get("params") or {},
            }
            proc.stdin.write(json.dumps(req, ensure_ascii=True) + "\n")
            proc.stdin.flush()
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                trace.append({"id": req["id"], "params": req["params"], "error": "mcp_session_timeout"})
                break
            q: queue.Queue[str] = queue.Queue(maxsize=1)

            def _reader() -> None:
                assert proc.stdout is not None
                q.put(proc.stdout.readline(MAX_MCP_LINE_BYTES + 1))

            rt = threading.Thread(target=_reader, daemon=True)
            rt.start()
            try:
                raw_line = q.get(timeout=remaining)
            except queue.Empty:
                trace.append({"id": req["id"], "params": req["params"], "error": "mcp_session_timeout"})
                break
            if not raw_line:
                trace.append({"id": req["id"], "params": req["params"], "error": "eof_from_mcp_server"})
                break
            if len(raw_line.encode("utf-8")) > MAX_MCP_LINE_BYTES:
                trace.append({"id": req["id"], "params": req["params"], "error": "mcp_response_too_large"})
                break
            try:
                parsed = json.loads(raw_line)
            except json.JSONDecodeError as exc:
                trace.append({"id": req["id"], "params": req["params"], "error": f"invalid_json:{exc.msg}"})
                continue
            trace.append({"id": req["id"], "params": req["params"], "response": parsed})
        return trace
    finally:
        try:
            if proc.stdin:
                proc.stdin.close()
            if proc.stdout:
                proc.stdout.close()
            proc.terminate()
            proc.wait(timeout=2.0)
        except Exception:
            try:
                proc.kill()
                proc.wait(timeout=1.0)
            except Exception:
                pass
