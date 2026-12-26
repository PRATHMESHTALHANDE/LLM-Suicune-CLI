"""LF-normalized SHA-256 manifest generator and verifier (stdlib only).

Note: Unsigned MANIFEST.sha256 detects accidental drift or unexpected edits;
it does not defend against an attacker who already holds local write access.
"""

from __future__ import annotations

import hashlib
from pathlib import Path

MANIFEST_NAME = "MANIFEST.sha256"
HASH_PREFIXES = ("suicune_cli", "catalogs")


def _sha256_lf_normalized(path: Path) -> str:
    data = path.read_bytes()
    if path.suffix in {".py", ".json", ".md", ".toml", ".txt"}:
        data = data.replace(b"\r\n", b"\n")
    return hashlib.sha256(data).hexdigest()


def collect_tracked_files(base_dir: Path) -> list[str]:
    rels: list[str] = []
    for prefix in HASH_PREFIXES:
        target = base_dir / prefix
        if not target.exists():
            continue
        for f in sorted(target.rglob("*")):
            if not f.is_file():
                continue
            if "__pycache__" in f.parts or f.suffix in {".pyc", ".pyo"}:
                continue
            rels.append(str(f.relative_to(base_dir)).replace("\\", "/"))
    return sorted(rels)


def generate_manifest(base_dir: Path, manifest_path: Path | None = None) -> Path:
    target = manifest_path or (base_dir / MANIFEST_NAME)
    lines = [f"{_sha256_lf_normalized(base_dir / rel)}  {rel}" for rel in collect_tracked_files(base_dir)]
    target.write_text("\n".join(lines) + "\n", encoding="utf-8", newline="\n")
    return target


def verify_manifest(base_dir: Path, manifest_path: Path | None = None) -> tuple[bool, list[str]]:
    target = manifest_path or (base_dir / MANIFEST_NAME)
    if not target.is_file():
        return False, [f"Manifest file not found: {target}"]
    errors: list[str] = []
    seen = 0
    for line_no, raw in enumerate(target.read_text(encoding="utf-8").splitlines(), start=1):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        parts = line.split("  ", 1)
        if len(parts) != 2:
            errors.append(f"Malformed manifest line {line_no}: {raw!r}")
            continue
        expected_hash, rel = parts
        file_path = (base_dir / rel).resolve()
        try:
            file_path.relative_to(base_dir.resolve())
        except ValueError:
            errors.append(f"Manifest path escapes root: {rel!r}")
            continue
        if not file_path.is_file():
            errors.append(f"Missing file: {rel}")
            continue
        actual_hash = _sha256_lf_normalized(file_path)
        if actual_hash != expected_hash:
            errors.append(f"Hash mismatch for {rel}")
        seen += 1
    if seen == 0 and not errors:
        errors.append("Manifest contains no entries")
    return len(errors) == 0, errors
