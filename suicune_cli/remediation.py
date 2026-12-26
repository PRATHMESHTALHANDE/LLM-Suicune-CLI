"""Architectural-first remediation advisor for findings and escalated chains."""

from __future__ import annotations

from typing import Any

_SEV_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3}


def build_remediation_plan(
    findings: list[dict[str, Any]],
    remediations: dict[str, dict[str, Any]],
    *,
    chains: list[dict[str, Any]] | None = None,
) -> list[dict[str, Any]]:
    seen: set[str] = set()
    items: list[dict[str, Any]] = []

    for rec in findings:
        if rec.get("status") != "FAIL" or rec.get("waived"):
            continue
        did = str(rec.get("detector_id", ""))
        if not did or did in seen:
            continue
        seen.add(did)
        rem = remediations.get(did, {})
        items.append(
            {
                "id": did,
                "kind": "detector",
                "severity": str(rec.get("severity", "medium")).lower(),
                "title": rem.get("title", f"Remediation for {did}"),
                "fix_controls": rem.get("fix_controls", ["Enforce strict server-side validation and least-privilege controls."]),
                "config_hint": rem.get("config_hint", "Review tool/route allowlists and output encoding configuration."),
                "prompt_hint": rem.get("prompt_hint", ""),
                "prompt_note": "Defense-in-depth only; do not rely on system prompt text as the sole security boundary.",
            }
        )

    for ch in chains or []:
        if ch.get("chain_status") != "ESCALATED":
            continue
        cid = str(ch.get("chain_id", ""))
        if cid in seen:
            continue
        seen.add(cid)
        rem = ch.get("remediation") or remediations.get(cid, {})
        items.append(
            {
                "id": cid,
                "kind": "attack_chain",
                "severity": str(ch.get("composite_severity", "high")).lower(),
                "title": rem.get("title", f"Break attack chain {cid}"),
                "fix_controls": rem.get("fix_controls", ["Break at least one causal link with architectural isolation."]),
                "config_hint": rem.get("config_hint", "Isolate untrusted inputs from privileged tools."),
                "prompt_hint": rem.get("prompt_hint", ""),
                "prompt_note": "Defense-in-depth only; enforce isolation outside the model.",
            }
        )

    items.sort(key=lambda x: (_SEV_ORDER.get(x["severity"], 9), x["id"]))
    return items


def format_remediation_text(plan: list[dict[str, Any]]) -> str:
    if not plan:
        return "No active FAIL findings or escalated chains require remediation."
    lines = ["# Remediation Plan (Architectural Controls First)", ""]
    for idx, it in enumerate(plan, start=1):
        lines.append(f"## {idx}. [{it['severity'].upper()}] {it['title']} (`{it['id']}`)")
        lines.append("- **Architectural controls:**")
        for fc in it["fix_controls"]:
            lines.append(f"  - {fc}")
        lines.append(f"- **Config recommendation:** {it['config_hint']}")
        if it.get("prompt_hint"):
            lines.append(f"- **System-prompt snippet** *({it['prompt_note']})*:")
            lines.append(f"  > {it['prompt_hint']}")
        lines.append("")
    return "\n".join(lines)
