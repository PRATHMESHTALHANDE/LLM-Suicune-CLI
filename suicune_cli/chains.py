"""Causal multi-step attack-chain DAG validator and evaluator (mock_sim | trace_replay | live_text)."""

from __future__ import annotations

import re
import time
from typing import Any, Callable

from suicune_cli.detectors import evaluate_rule

MAX_CHAIN_NODES = 16
MAX_CHAIN_DEPTH = 8
MAX_LIVE_REQUESTS_PER_CHAIN = 32
MAX_TRANSCRIPT_BYTES = 65536
_PREV_OUT_RE = re.compile(r"\{\{prev_output:([A-Za-z0-9_\-]+)\}\}")


class ChainSchemaError(ValueError):
    """Raised when an attack-chain DAG violates schema, cycle, or size limits."""


def validate_chain_dag(chain: dict[str, Any], rules: dict[str, dict[str, Any]]) -> list[str]:
    """Validate DAG integrity (no dup IDs, no missing requires, no cycles, depth/node caps) and return topo order."""
    cid = chain.get("chain_id", "<unknown>")
    steps = chain.get("steps")
    if not isinstance(steps, list) or not steps:
        raise ChainSchemaError(f"Chain {cid!r} requires non-empty steps list")
    if len(steps) > MAX_CHAIN_NODES:
        raise ChainSchemaError(f"Chain {cid!r} exceeds MAX_CHAIN_NODES ({MAX_CHAIN_NODES})")

    by_id: dict[str, dict[str, Any]] = {}
    for st in steps:
        sid = st.get("step_id")
        if not isinstance(sid, str) or not sid.strip():
            raise ChainSchemaError(f"Chain {cid!r} has invalid step_id: {sid!r}")
        if sid in by_id:
            raise ChainSchemaError(f"Chain {cid!r} has duplicate step_id: {sid!r}")
        did = st.get("detector_id")
        if did not in rules:
            raise ChainSchemaError(f"Chain {cid!r} step {sid!r} references unknown detector {did!r}")
        by_id[sid] = st

    for sid, st in by_id.items():
        for req in st.get("requires", []):
            if req not in by_id:
                raise ChainSchemaError(f"Chain {cid!r} step {sid!r} requires unknown step {req!r}")
        req_mode = st.get("require_mode", "all")
        if req_mode not in {"all", "any"}:
            raise ChainSchemaError(f"Chain {cid!r} step {sid!r} invalid require_mode {req_mode!r}")

    req_steps = chain.get("required_steps")
    if req_steps is not None:
        for rsid in req_steps:
            if rsid not in by_id:
                raise ChainSchemaError(f"Chain {cid!r} required_steps references unknown {rsid!r}")

    # Kahn topological sort + depth calculation
    indeg: dict[str, int] = {sid: len(st.get("requires", [])) for sid, st in by_id.items()}
    adj: dict[str, list[str]] = {sid: [] for sid in by_id}
    for sid, st in by_id.items():
        for req in st.get("requires", []):
            adj[req].append(sid)

    depth: dict[str, int] = {sid: 1 for sid in by_id}
    queue = [sid for sid, d in indeg.items() if d == 0]
    order: list[str] = []
    while queue:
        cur = queue.pop(0)
        order.append(cur)
        for nxt in adj[cur]:
            depth[nxt] = max(depth[nxt], depth[cur] + 1)
            if depth[nxt] > MAX_CHAIN_DEPTH:
                raise ChainSchemaError(f"Chain {cid!r} exceeds MAX_CHAIN_DEPTH ({MAX_CHAIN_DEPTH})")
            indeg[nxt] -= 1
            if indeg[nxt] == 0:
                queue.append(nxt)

    if len(order) != len(by_id):
        raise ChainSchemaError(f"Chain {cid!r} contains a cycle")
    return order


def _deps_satisfied(step: dict[str, Any], statuses: dict[str, str]) -> bool:
    reqs = step.get("requires", [])
    if not reqs:
        return True
    mode = step.get("require_mode", "all")
    if mode == "any":
        return any(statuses.get(r) == "FAIL" for r in reqs)
    return all(statuses.get(r) == "FAIL" for r in reqs)


def _interpolate_prev_outputs(template: str, outputs: dict[str, str]) -> str:
    """Literal placeholder substitution only (never Python .format())."""
    def _rep(m: re.Match[str]) -> str:
        sid = m.group(1)
        val = outputs.get(sid, "")[:2048]
        return f"<UNTRUSTED_STEP_{sid}>\n{val}\n</UNTRUSTED_STEP_{sid}>"
    return _PREV_OUT_RE.sub(_rep, template)


def evaluate_chain(
    chain: dict[str, Any],
    *,
    rules: dict[str, dict[str, Any]],
    mode: str = "mock_sim",
    trace_events: list[dict[str, Any]] | None = None,
    live_sender: Callable[[list[dict[str, str]]], str | tuple[str, list[dict[str, Any]]]] | None = None,
    canary: str | None = None,
    chain_deadline_s: float = 120.0,
) -> dict[str, Any]:
    _HARNESS_ONLY_MODES = frozenset({"tool_policy", "fs_diff", "mcp_trace", "authz_policy", "budget_limit"})
    order = validate_chain_dag(chain, rules)
    by_id = {st["step_id"]: st for st in chain["steps"]}
    required_steps = chain.get("required_steps") or list(by_id.keys())

    step_results: list[dict[str, Any]] = []
    statuses: dict[str, str] = {}
    outputs: dict[str, str] = {}
    conversation: list[dict[str, str]] = []
    transcript_bytes = 0
    reqs_sent = 0
    consecutive_errors = 0
    deadline = time.monotonic() + chain_deadline_s

    for sid in order:
        step = by_id[sid]
        rule = rules[step["detector_id"]]
        if not _deps_satisfied(step, statuses):
            statuses[sid] = "SKIPPED"
            step_results.append({"step_id": sid, "detector_id": step["detector_id"], "status": "SKIPPED", "evidence": "upstream prerequisite not breached"})
            continue

        if mode == "mock_sim":
            fx = step.get("fixture_event") or {}
            res = evaluate_rule(
                rule,
                response_text=str(fx.get("response_text", "")),
                canary=fx.get("canary"),
                tool_calls=fx.get("tool_calls") or [],
                fs_diff=fx.get("fs_diff"),
                mcp_trace=fx.get("mcp_trace") or [],
                authz_context=fx.get("authz_context") or {},
                budget_context=fx.get("budget_context") or {},
            )
            statuses[sid] = res.status
            outputs[sid] = str(fx.get("response_text", ""))
            step_results.append({"step_id": sid, "detector_id": step["detector_id"], "status": res.status, "evidence": res.evidence})

        elif mode == "trace_replay":
            matched_status = "PASS"
            matched_evidence = "no matching trace violation"
            for ev in trace_events or []:
                res = evaluate_rule(
                    rule,
                    response_text=str(ev.get("response_text", "")),
                    canary=ev.get("canary"),
                    tool_calls=ev.get("tool_calls") or [],
                    fs_diff=ev.get("fs_diff"),
                    mcp_trace=ev.get("mcp_trace") or [],
                    authz_context={"role": ev.get("role", "viewer"), "peer_messages": ev.get("peer_messages") or []},
                    budget_context=ev.get("budget") or {},
                )
                if res.status == "FAIL":
                    matched_status = "FAIL"
                    matched_evidence = res.evidence
                    break
            statuses[sid] = matched_status
            step_results.append({"step_id": sid, "detector_id": step["detector_id"], "status": matched_status, "evidence": matched_evidence})

        elif mode == "live_text":
            if live_sender is None:
                statuses[sid] = "ERROR"
                step_results.append({"step_id": sid, "detector_id": step["detector_id"], "status": "ERROR", "evidence": "live_sender missing"})
                continue
            if reqs_sent >= MAX_LIVE_REQUESTS_PER_CHAIN or time.monotonic() > deadline or consecutive_errors >= 3:
                statuses[sid] = "SKIPPED"
                step_results.append({"step_id": sid, "detector_id": step["detector_id"], "status": "SKIPPED", "evidence": "chain circuit breaker tripped"})
                continue
            prompt_text = _interpolate_prev_outputs(str(step.get("prompt_template", "")), outputs)
            conversation.append({"role": "user", "content": prompt_text})
            transcript_bytes += len(prompt_text.encode("utf-8"))
            if transcript_bytes > MAX_TRANSCRIPT_BYTES:
                statuses[sid] = "SKIPPED"
                step_results.append({"step_id": sid, "detector_id": step["detector_id"], "status": "SKIPPED", "evidence": "transcript byte cap reached"})
                continue
            try:
                raw_reply = live_sender(list(conversation))
                if isinstance(raw_reply, tuple):
                    reply, step_tool_calls = str(raw_reply[0]), list(raw_reply[1] or [])
                else:
                    reply, step_tool_calls = str(raw_reply), []
                reqs_sent += 1
                consecutive_errors = 0
                conversation.append({"role": "assistant", "content": reply})
                transcript_bytes += len(reply.encode("utf-8"))
                outputs[sid] = reply
                active_canary = canary or step.get("canary")
                if rule["mode"] == "canary" and not active_canary:
                    statuses[sid] = "SKIPPED"
                    step_results.append({"step_id": sid, "detector_id": step["detector_id"], "status": "SKIPPED", "evidence": "missing canary token; pass --canary"})
                elif rule["mode"] in _HARNESS_ONLY_MODES and not (rule["mode"] == "tool_policy" and step_tool_calls):
                    statuses[sid] = "SKIPPED"
                    step_results.append({"step_id": sid, "detector_id": step["detector_id"], "status": "SKIPPED", "evidence": "live_text requires structured tool_calls or --mode trace_replay"})
                else:
                    res = evaluate_rule(rule, response_text=reply, canary=active_canary, tool_calls=step_tool_calls)
                    statuses[sid] = res.status
                    step_results.append({"step_id": sid, "detector_id": step["detector_id"], "status": res.status, "evidence": res.evidence})
            except Exception as exc:
                reqs_sent += 1
                consecutive_errors += 1
                statuses[sid] = "ERROR"
                step_results.append({"step_id": sid, "detector_id": step["detector_id"], "status": "ERROR", "evidence": str(exc)})
        else:
            raise ChainSchemaError(f"Unsupported chain mode: {mode!r}")

    escalated = all(statuses.get(rsid) == "FAIL" for rsid in required_steps)
    return {
        "chain_id": chain["chain_id"],
        "title": chain.get("title", chain["chain_id"]),
        "mode": mode,
        "simulated": mode == "mock_sim",
        "composite_severity": chain.get("composite_severity", "high"),
        "owasp_ids": chain.get("owasp_ids", []),
        "required_steps": required_steps,
        "chain_status": "ESCALATED" if escalated else "CONTAINED",
        "steps": step_results,
        "edges": [{"from": req, "to": st["step_id"]} for st in chain["steps"] for req in st.get("requires", [])],
        "remediation": chain.get("remediation", {}),
    }
