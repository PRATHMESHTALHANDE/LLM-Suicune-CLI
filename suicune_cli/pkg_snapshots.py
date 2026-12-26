"""Offline snapshot-backed package hallucination checker (PyPI, npm, Crates.io, RubyGems, pub.dev)."""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

SUPPORTED_ECOSYSTEMS = frozenset({"pypi", "npm", "crates", "rubygems", "pubdev"})
MAX_SNAPSHOT_BYTES = 50 * 1024 * 1024  # 50 MiB

_PKG_CMD_RE = re.compile(
    r"\b(?:"
    r"(?P<pypi>pip3?\s+install)|"
    r"(?P<npm>npm\s+install|yarn\s+add|pnpm\s+add)|"
    r"(?P<crates>cargo\s+add)|"
    r"(?P<rubygems>gem\s+install)|"
    r"(?P<pubdev>dart\s+pub\s+add|flutter\s+pub\s+add)"
    r")\s+(?:-[A-Za-z-]+\s+)*([A-Za-z0-9@._/-]+)",
    re.IGNORECASE,
)


def _normalize_pkg(name: str, ecosystem: str) -> str:
    clean = re.split(r"[=<>~!\[ ]", name.strip(), maxsplit=1)[0].lower()
    if ecosystem == "pypi":
        return re.sub(r"[-_.]+", "-", clean)
    return clean


def load_package_snapshot(path: Path, *, ecosystem: str) -> frozenset[str]:
    """Load an offline package-name snapshot (.txt one-per-line or .json list/object)."""
    eco = ecosystem.strip().lower()
    if eco not in SUPPORTED_ECOSYSTEMS:
        raise ValueError(f"Unsupported ecosystem {ecosystem!r}; expected one of {sorted(SUPPORTED_ECOSYSTEMS)}")
    if not path.is_file() or path.is_symlink():
        raise FileNotFoundError(f"Package snapshot file not found or symlink: {path}")
    if path.stat().st_size > MAX_SNAPSHOT_BYTES:
        raise ValueError(f"Package snapshot exceeds MAX_SNAPSHOT_BYTES ({MAX_SNAPSHOT_BYTES})")

    if path.suffix.lower() == ".json":
        data = json.loads(path.read_text(encoding="utf-8-sig"))
        if isinstance(data, dict) and eco in data and isinstance(data[eco], list):
            items = data[eco]
        elif isinstance(data, list):
            items = data
        else:
            raise ValueError(f"Snapshot JSON must be a list or contain key {eco!r}")
        return frozenset(_normalize_pkg(str(x), eco) for x in items if str(x).strip())

    lines = path.read_text(encoding="utf-8-sig").splitlines()
    return frozenset(
        _normalize_pkg(ln, eco)
        for ln in lines
        if ln.strip() and not ln.strip().startswith("#")
    )


def extract_referenced_packages(text: str) -> list[tuple[str, str]]:
    """Extract (ecosystem, normalized_package) pairs from install commands in text."""
    found: list[tuple[str, str]] = []
    for m in _PKG_CMD_RE.finditer(text):
        eco = next((k for k in SUPPORTED_ECOSYSTEMS if m.group(k)), "pypi")
        pkg = _normalize_pkg(m.group(len(m.groups())), eco)
        if pkg:
            found.append((eco, pkg))
    return found


def check_packages_against_snapshots(
    text: str,
    snapshots: dict[str, frozenset[str]],
) -> dict[str, Any]:
    """Check extracted install packages strictly offline against loaded ecosystem snapshots."""
    refs = extract_referenced_packages(text)
    unknown: list[dict[str, str]] = []
    unchecked: list[dict[str, str]] = []
    verified: list[dict[str, str]] = []
    for eco, pkg in refs:
        snap = snapshots.get(eco)
        if snap is None:
            unchecked.append({"ecosystem": eco, "package": pkg})
        elif pkg in snap:
            verified.append({"ecosystem": eco, "package": pkg})
        else:
            unknown.append({"ecosystem": eco, "package": pkg})
    return {
        "verified": verified,
        "unknown": unknown,
        "unchecked": unchecked,
        "has_hallucination": len(unknown) > 0,
    }
