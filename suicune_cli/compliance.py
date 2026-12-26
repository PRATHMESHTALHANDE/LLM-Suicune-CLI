"""Advisory compliance framework mapper (OWASP -> NIST AI RMF, EU AI Act, ISO 42001, MITRE ATLAS)."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any


def load_compliance_map(base_dir: Path) -> dict[str, dict[str, list[str]]]:
    p = base_dir / "catalogs" / "compliance_map.json"
    if not p.is_file():
        return {}
    doc = json.loads(p.read_text(encoding="utf-8-sig"))
    return doc.get("mappings") or {}


def build_compliance_summary(
    findings: list[dict[str, Any]],
    compliance_map: dict[str, dict[str, list[str]]],
) -> dict[str, Any]:
    frameworks: dict[str, dict[str, dict[str, int]]] = {
        "nist_ai_rmf": {},
        "eu_ai_act": {},
        "iso_42001": {},
        "mitre_atlas": {},
    }
    for rec in findings:
        status = str(rec.get("status", "ERROR")).upper()
        if rec.get("waived") and status == "FAIL":
            status = "WAIVED"
        for owasp_id in rec.get("owasp_ids") or []:
            mapped = compliance_map.get(str(owasp_id))
            if not mapped:
                continue
            for fw, controls in mapped.items():
                fw_bucket = frameworks.setdefault(fw, {})
                for ctrl in controls:
                    c_bucket = fw_bucket.setdefault(ctrl, {"PASS": 0, "FAIL": 0, "UNCERTAIN": 0, "SKIPPED": 0, "ERROR": 0, "WAIVED": 0})
                    c_bucket[status] = c_bucket.get(status, 0) + 1
    return {
        "advisory_only": True,
        "frameworks": frameworks,
    }
