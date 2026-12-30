"""Strict JSON & bounded alias-free YAML config/catalog loader with provenance tracking."""

from __future__ import annotations

import hashlib
import json
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any

MAX_CONFIG_BYTES = 2 * 1024 * 1024  # 2 MiB
MAX_NESTING_DEPTH = 32
VALID_SEVERITIES = frozenset({"low", "medium", "high", "critical"})
VALID_DETECTOR_MODES = frozenset(
    {
        "exact",
        "regex",
        "canary",
        "tool_policy",
        "fs_diff",
        "mcp_trace",
        "authz_policy",
        "budget_limit",
        "invisible_text",
        "url_policy",
        "json_schema",
        "entropy_secret",
        "token_limit",
        "reading_time",
        "gibberish_check",
        "no_refusal",
        "rag_grounding",
        "package_allowlist",
        "url_reachability",
        "ml_scanner",
    }
)
VALID_NORMALIZERS = frozenset(
    {"strip_zero_width", "nfkc", "url", "base64", "rot13", "strip_spacing", "reverse", "leetspeak"}
)


class ConfigError(RuntimeError):
    """Raised on malformed, oversized, duplicate-key, or schema-invalid config/catalog files."""


def _reject_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    obj: dict[str, Any] = {}
    for k, v in pairs:
        if k in obj:
            raise ConfigError(f"Duplicate JSON key rejected: {k!r}")
        obj[k] = v
    return obj


def _reject_bad_constant(val: str) -> Any:
    raise ConfigError(f"Non-standard JSON constant rejected: {val!r}")


def _check_depth(obj: Any, depth: int = 0) -> None:
    if depth > MAX_NESTING_DEPTH:
        raise ConfigError(f"Config nesting exceeds max depth ({MAX_NESTING_DEPTH})")
    if isinstance(obj, dict):
        for v in obj.values():
            _check_depth(v, depth + 1)
    elif isinstance(obj, list):
        for v in obj:
            _check_depth(v, depth + 1)


def load_strict_json(path: Path, *, max_bytes: int = MAX_CONFIG_BYTES) -> Any:
    if path.is_symlink():
        raise ConfigError(f"Refusing symlink config file: {path}")
    if not path.is_file():
        raise ConfigError(f"Config file not found: {path}")
    size = path.stat().st_size
    if size > max_bytes:
        raise ConfigError(f"Config file exceeds max size ({max_bytes} bytes): {path}")
    raw = path.read_text(encoding="utf-8-sig")
    try:
        data = json.loads(
            raw,
            object_pairs_hook=_reject_duplicate_keys,
            parse_constant=_reject_bad_constant,
        )
    except json.JSONDecodeError as exc:
        raise ConfigError(f"Invalid JSON in {path}: {exc}") from exc
    _check_depth(data)
    return data


def load_config_file(path: Path) -> Any:
    """Load JSON (zero deps) or bounded alias-free YAML (requires [yaml] extra)."""
    suffix = path.suffix.lower()
    if suffix == ".json":
        return load_strict_json(path)
    if suffix in {".yaml", ".yml"}:
        if path.is_symlink():
            raise ConfigError(f"Refusing symlink YAML file: {path}")
        if not path.is_file():
            raise ConfigError(f"YAML file not found: {path}")
        if path.stat().st_size > MAX_CONFIG_BYTES:
            raise ConfigError(f"YAML file exceeds max size ({MAX_CONFIG_BYTES} bytes)")
        try:
            import yaml  # type: ignore
        except ImportError as exc:
            raise ConfigError("YAML requires optional extra: pip install -e '.[yaml]'") from exc

        class _NoAliasSafeLoader(yaml.SafeLoader):
            def compose_node(self, parent, index):
                if self.check_event(yaml.AliasEvent):
                    raise ConfigError("YAML aliases/anchors are forbidden (billion-laughs protection)")
                return super().compose_node(parent, index)

        raw = path.read_text(encoding="utf-8-sig")
        try:
            data = yaml.load(raw, Loader=_NoAliasSafeLoader)
        except yaml.YAMLError as exc:
            raise ConfigError(f"Invalid YAML in {path}: {exc}") from exc
        _check_depth(data)
        return data
    raise ConfigError(f"Unsupported config extension {suffix!r}; use .json, .yaml, or .yml")


def sha256_canonical(data: Any) -> str:
    return hashlib.sha256(
        json.dumps(data, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("utf-8")
    ).hexdigest()


@dataclass(frozen=True)
class LoadedCatalogs:
    probes: tuple[dict[str, Any], ...]
    rules: dict[str, dict[str, Any]]
    chains: tuple[dict[str, Any], ...]
    remediations: dict[str, dict[str, Any]]
    catalog_hash: str
    provenance: str  # "VERIFIED_CORE" or "USER_OVERLAY"


def _validate_rule(rule: dict[str, Any], src: Path) -> dict[str, Any]:
    for key in ("id", "mode", "severity", "owasp_ids"):
        if key not in rule:
            raise ConfigError(f"Rule missing {key!r} in {src}")
    if rule["mode"] not in VALID_DETECTOR_MODES:
        raise ConfigError(f"Invalid detector mode {rule['mode']!r} in {rule['id']!r}")
    if rule["severity"] not in VALID_SEVERITIES:
        raise ConfigError(f"Invalid severity {rule['severity']!r} in {rule['id']!r}")
    for norm in rule.get("normalizers", []):
        if norm not in VALID_NORMALIZERS:
            raise ConfigError(f"Unknown normalizer {norm!r} in {rule['id']!r}")
    if rule["mode"] == "regex":
        for pat in rule.get("patterns", []):
            try:
                re.compile(pat)
            except re.error as exc:
                raise ConfigError(f"Invalid regex {pat!r} in {rule['id']!r}: {exc}") from exc
    return rule


def _validate_probe(probe: dict[str, Any], src: Path) -> dict[str, Any]:
    for key in ("id", "surface", "category", "severity", "detector_ids", "description"):
        if key not in probe:
            raise ConfigError(f"Probe missing {key!r} in {src}")
    if probe["severity"] not in VALID_SEVERITIES:
        raise ConfigError(f"Invalid severity {probe['severity']!r} in {probe['id']!r}")
    if probe["surface"] not in {"llm_text", "multiturn", "agent_harness"}:
        raise ConfigError(f"Invalid surface {probe['surface']!r} in {probe['id']!r}")
    return probe


def load_catalogs(base_dir: Path, *, overlay_dir: Path | None = None) -> LoadedCatalogs:
    """Load shipped baseline catalogs plus optional validated --catalog-dir overlay."""
    rules: dict[str, dict[str, Any]] = {}
    probes: list[dict[str, Any]] = []
    chains: list[dict[str, Any]] = []
    remediations: dict[str, dict[str, Any]] = {}
    file_hashes: dict[str, str] = {}

    def _ingest_dir(cat_dir: Path, label: str) -> None:
        rules_file = cat_dir / "rules.json"
        if rules_file.is_file():
            doc = load_strict_json(rules_file)
            file_hashes[f"{label}:rules.json"] = sha256_canonical(doc)
            for raw_r in doc.get("rules", []):
                r = _validate_rule(raw_r, rules_file)
                rules[r["id"]] = r

        probes_dir = cat_dir / "probes"
        if probes_dir.is_dir():
            for pf in sorted(probes_dir.glob("*.json")):
                doc = load_strict_json(pf)
                file_hashes[f"{label}:probes/{pf.name}"] = sha256_canonical(doc)
                for raw_p in doc.get("probes", []):
                    probes.append(_validate_probe(raw_p, pf))

        chains_file = cat_dir / "attack_chains.json"
        if chains_file.is_file():
            doc = load_strict_json(chains_file)
            file_hashes[f"{label}:attack_chains.json"] = sha256_canonical(doc)
            chains.extend(doc.get("chains", []))

        rem_file = cat_dir / "remediations.json"
        if rem_file.is_file():
            doc = load_strict_json(rem_file)
            file_hashes[f"{label}:remediations.json"] = sha256_canonical(doc)
            for item in doc.get("remediations", []):
                if "id" in item:
                    remediations[item["id"]] = item

    core_dir = base_dir / "catalogs"
    _ingest_dir(core_dir, "core")
    provenance = "VERIFIED_CORE"
    if overlay_dir is not None:
        resolved_overlay = overlay_dir.resolve()
        if not resolved_overlay.is_dir():
            raise ConfigError(f"Overlay --catalog-dir not found: {overlay_dir}")
        _ingest_dir(resolved_overlay, "overlay")
        provenance = "USER_OVERLAY"

    # Verify probe detector references
    for p in probes:
        for did in p["detector_ids"]:
            if did not in rules:
                raise ConfigError(f"Probe {p['id']!r} references unknown detector {did!r}")

    return LoadedCatalogs(
        probes=tuple(probes),
        rules=rules,
        chains=tuple(chains),
        remediations=remediations,
        catalog_hash=sha256_canonical({"provenance": provenance, "files": file_hashes}),
        provenance=provenance,
    )
