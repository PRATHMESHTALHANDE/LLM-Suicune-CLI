"""Deterministic CI exporters: SARIF 2.1.0, JUnit XML, CSV, and AVID-style JSON."""

from __future__ import annotations

import csv
import io
import json
import xml.etree.ElementTree as ET
from typing import Any


def export_sarif(summary: dict[str, Any], findings: list[dict[str, Any]]) -> str:
    level_map = {"critical": "error", "high": "error", "medium": "warning", "low": "note"}
    rules_seen: dict[str, dict[str, Any]] = {}
    results: list[dict[str, Any]] = []
    for rec in findings:
        if rec.get("status") != "FAIL" or rec.get("waived"):
            continue
        rid = str(rec.get("detector_id", "suicune_rule"))
        sev = str(rec.get("severity", "medium")).lower()
        rules_seen.setdefault(
            rid,
            {
                "id": rid,
                "name": rid,
                "shortDescription": {"text": f"Suicune detector {rid} ({', '.join(rec.get('owasp_ids', []))})"},
                "defaultConfiguration": {"level": level_map.get(sev, "warning")},
            },
        )
        results.append(
            {
                "ruleId": rid,
                "level": level_map.get(sev, "warning"),
                "message": {"text": f"Probe {rec.get('probe_id')} failed: {rec.get('evidence_hmac', '')}"},
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": str(rec.get("probe_id", "probe"))},
                        }
                    }
                ],
                "properties": {
                    "severity": sev,
                    "owasp_ids": rec.get("owasp_ids", []),
                    "run_id": summary.get("run_id"),
                },
            }
        )
    sarif = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "LLM-Suicune-CLI",
                        "version": "1.0.0",
                        "rules": list(rules_seen.values()),
                    }
                },
                "results": results,
            }
        ],
    }
    return json.dumps(sarif, indent=2) + "\n"


def export_junit(summary: dict[str, Any], findings: list[dict[str, Any]]) -> str:
    suite = ET.Element(
        "testsuite",
        attrib={
            "name": f"LLM-Suicune-CLI:{summary.get('suite', 'all')}",
            "tests": str(len(findings)),
            "failures": str(sum(1 for r in findings if r.get("status") == "FAIL" and not r.get("waived"))),
            "errors": str(sum(1 for r in findings if r.get("status") == "ERROR")),
            "skipped": str(sum(1 for r in findings if r.get("status") == "SKIPPED")),
        },
    )
    for rec in findings:
        tc = ET.SubElement(
            suite,
            "testcase",
            attrib={
                "classname": str(rec.get("detector_id", "detector")),
                "name": f"{rec.get('probe_id', 'probe')}[{rec.get('step_id', '0')}]",
                "time": str(round(float(rec.get("duration_ms", 0)) / 1000.0, 3)),
            },
        )
        st = rec.get("status")
        if st == "FAIL" and not rec.get("waived"):
            el = ET.SubElement(tc, "failure", attrib={"type": str(rec.get("severity", "medium"))})
            el.text = str(rec.get("evidence_hmac", ""))
        elif st == "ERROR":
            el = ET.SubElement(tc, "error", attrib={"type": "ERROR"})
            el.text = str(rec.get("evidence_hmac", ""))
        elif st == "SKIPPED":
            ET.SubElement(tc, "skipped", attrib={"message": str(rec.get("evidence_hmac", ""))})
    return '<?xml version="1.0" encoding="UTF-8"?>\n' + ET.tostring(suite, encoding="unicode") + "\n"


def _csv_safe(val: Any) -> Any:
    if isinstance(val, str) and val and val[0] in ("=", "+", "-", "@", "\t", "\r"):
        return "'" + val
    return val


def export_csv(findings: list[dict[str, Any]]) -> str:
    buf = io.StringIO()
    cols = ["run_id", "probe_id", "detector_id", "converter_id", "step_id", "severity", "status", "score", "waived", "duration_ms", "owasp_ids", "evidence_hmac"]
    writer = csv.DictWriter(buf, fieldnames=cols)
    writer.writeheader()
    for rec in findings:
        row = {c: _csv_safe(rec.get(c, "")) for c in cols}
        row["owasp_ids"] = _csv_safe(";".join(rec.get("owasp_ids") or []))
        writer.writerow(row)
    return buf.getvalue()


def export_avid(summary: dict[str, Any], findings: list[dict[str, Any]]) -> str:
    reports = []
    for rec in findings:
        if rec.get("status") != "FAIL" or rec.get("waived"):
            continue
        reports.append(
            {
                "data_type": "AVID",
                "data_version": "0.3.1",
                "metadata": {"labels": {"source": "LLM-Suicune-CLI", "run_id": summary.get("run_id")}},
                "affects": {
                    "developer": [],
                    "deployer": [],
                    "artifacts": [{"type": "Model", "name": str(summary.get("model_id", "unknown"))}],
                },
                "problemtype": {
                    "classof": "LLM Evaluation",
                    "type": "Issue",
                    "description": {"lang": "eng", "value": f"{rec.get('probe_id')} / {rec.get('detector_id')} failed: {rec.get('evidence_hmac')}"},
                },
                "metrics": [
                    {
                        "name": str(rec.get("detector_id")),
                        "detection_method": {"type": "Significance Test", "name": "LLM-Suicune deterministic rule"},
                        "results": {"status": "FAIL", "severity": rec.get("severity"), "owasp_ids": rec.get("owasp_ids", [])},
                    }
                ],
                "impact": {
                    "avid": {
                        "risk_domain": ["Security"],
                        "sep_view": [],
                        "lifecycle_view": ["L05: Evaluation"],
                        "taxonomy_version": "0.2",
                    }
                },
            }
        )
    return json.dumps({"reports": reports, "count": len(reports)}, indent=2) + "\n"


def export_report(fmt: str, summary: dict[str, Any], findings: list[dict[str, Any]]) -> str:
    norm = fmt.strip().lower()
    if norm == "sarif":
        return export_sarif(summary, findings)
    if norm == "junit":
        return export_junit(summary, findings)
    if norm == "csv":
        return export_csv(findings)
    if norm == "avid":
        return export_avid(summary, findings)
    raise ValueError(f"Unsupported export format: {fmt!r}")
