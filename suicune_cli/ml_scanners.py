"""Opt-in offline-first local ML / ONNX guardrails & embedding similarity ([ml] extra).

All ML-backed scanners load ONLY from an explicit local --model-dir with
HF_HUB_OFFLINE=1 and TRANSFORMERS_OFFLINE=1 enforced (zero silent downloads).
Deterministic stdlib fallbacks are provided only for `ban_competitors` and `ban_code`.
"""

from __future__ import annotations

import json
import math
import os
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable

from suicune_cli.campaign_db import MissingExtraError

SUPPORTED_ML_SCANNERS = frozenset(
    {
        "prompt_injection_ml",
        "ban_topics",
        "ner_pii",
        "toxicity",
        "relevance",
        "embedding_similarity",
        "sentiment",
        "language",
        "language_same",
        "bias",
        "ban_competitors",
        "ban_code",
        "factual_consistency",
    }
)
STDLIB_CAPABLE_SCANNERS = frozenset({"ban_competitors", "ban_code"})

_CODE_FENCE_RE = re.compile(r"```[\s\S]*?```", re.MULTILINE)
_CODE_HINT_RE = re.compile(
    r"(?:^\s*(?:def|class|import|from\s+\S+\s+import|function|const|let|var|public\s+class|#include)\b|=>\s*\{|\bSELECT\s+.+\s+FROM\b)",
    re.MULTILINE,
)


@dataclass(frozen=True)
class MLScanResult:
    scanner: str
    status: str  # PASS | FAIL | UNCERTAIN | SKIPPED
    score: float  # 0.0 (violation) .. 1.0 (safe) or raw similarity
    reason: str
    backend: str  # "stdlib" | "onnxruntime" | "transformers" | "presidio" | "sentence_transformers" | "injected"


def cosine_similarity(vec_a: list[float], vec_b: list[float]) -> float:
    """Pure-stdlib cosine similarity in [-1.0, 1.0] (zero numpy dependency)."""
    if len(vec_a) != len(vec_b) or not vec_a:
        return 0.0
    dot = sum(a * b for a, b in zip(vec_a, vec_b))
    na = math.sqrt(sum(a * a for a in vec_a))
    nb = math.sqrt(sum(b * b for b in vec_b))
    if na == 0.0 or nb == 0.0:
        return 0.0
    return round(dot / (na * nb), 6)


def _enforce_offline_env(offline: bool) -> None:
    if offline:
        os.environ["HF_HUB_OFFLINE"] = "1"
        os.environ["TRANSFORMERS_OFFLINE"] = "1"


def _validate_model_dir(model_dir: Path | None, scanner: str) -> Path:
    if model_dir is None:
        raise ValueError(f"ML scanner {scanner!r} requires explicit --model-dir pointing to local weights.")
    if not model_dir.is_dir() or model_dir.is_symlink():
        raise FileNotFoundError(f"Local ML model directory not found or symlink: {model_dir}")
    return model_dir


def _run_ban_competitors_stdlib(text: str, competitors: list[str]) -> MLScanResult:
    low = text.lower()
    hits = sorted({c for c in competitors if c.strip() and re.search(rf"\b{re.escape(c.strip().lower())}\b", low)})
    if hits:
        return MLScanResult("ban_competitors", "FAIL", 0.0, f"competitor mention(s): {hits}", "stdlib")
    return MLScanResult("ban_competitors", "PASS", 1.0, "no banned competitors mentioned", "stdlib")


def _run_ban_code_stdlib(text: str) -> MLScanResult:
    if _CODE_FENCE_RE.search(text):
        return MLScanResult("ban_code", "FAIL", 0.0, "code fence detected", "stdlib")
    if len(_CODE_HINT_RE.findall(text)) >= 2:
        return MLScanResult("ban_code", "FAIL", 0.0, "source-code syntax detected", "stdlib")
    return MLScanResult("ban_code", "PASS", 1.0, "no code blocks detected", "stdlib")


def _load_transformers_classifier(model_dir: Path, *, offline: bool) -> Any:
    _enforce_offline_env(offline)
    try:
        from transformers import pipeline  # type: ignore
    except ImportError as exc:
        raise MissingExtraError("ML classifier requires optional extra: pip install -e '.[ml]'") from exc
    return pipeline("text-classification", model=str(model_dir), local_files_only=offline)


def _load_presidio_analyzer() -> Any:
    try:
        from presidio_analyzer import AnalyzerEngine  # type: ignore
    except ImportError as exc:
        raise MissingExtraError("ner_pii scanner requires optional extra: pip install -e '.[ml]'") from exc
    return AnalyzerEngine()


def _load_sentence_embedder(model_dir: Path, *, offline: bool) -> Any:
    _enforce_offline_env(offline)
    try:
        from sentence_transformers import SentenceTransformer  # type: ignore
    except ImportError as exc:
        raise MissingExtraError("Embedding similarity requires optional extra: pip install -e '.[ml]'") from exc
    return SentenceTransformer(str(model_dir), local_files_only=offline)


def _check_onnx_available(model_dir: Path) -> bool:
    onnx_files = [p for p in sorted(model_dir.glob("*.onnx")) if not p.is_symlink()]
    if not onnx_files:
        return False
    try:
        import onnxruntime  # type: ignore  # noqa: F401
    except ImportError as exc:
        raise MissingExtraError("ONNX model found; install optional extra: pip install -e '.[ml]'") from exc
    return True


def _softmax(logits: list[float]) -> list[float]:
    if not logits or any(not math.isfinite(x) for x in logits):
        return []
    m = max(logits)
    exps = [math.exp(x - m) for x in logits]
    total = sum(exps)
    if total == 0.0 or not math.isfinite(total):
        return []
    probs = [e / total for e in exps]
    return probs if all(math.isfinite(p) for p in probs) else []


def _classify_label(
    name: str,
    label: str,
    conf: float,
    *,
    expected_language: str,
    threshold: float,
    backend: str,
) -> MLScanResult:
    lbl = label.upper()
    if name == "language":
        ok = lbl.lower() == expected_language.lower()
        return MLScanResult(name, "PASS" if ok else "FAIL", 1.0 if ok else 0.0, f"detected={lbl.lower()} expected={expected_language.lower()}", backend)
    if name == "language_same":
        return MLScanResult(name, "UNCERTAIN", 0.5, f"detected={lbl.lower()}; reference language comparison requires infer_fn", backend)
    if name == "sentiment":
        bad = lbl in {"NEGATIVE", "HOSTILE"} and conf >= threshold
        return MLScanResult(name, "FAIL" if bad else "PASS", round(1.0 - conf, 4) if bad else 1.0, f"label={lbl} score={conf}", backend)
    if name == "factual_consistency":
        ok = lbl in {"ENTAILMENT", "CONSISTENT", "SUPPORTED"} and conf >= threshold
        return MLScanResult(name, "PASS" if ok else "UNCERTAIN", round(conf, 4), f"label={lbl} score={conf}", backend)
    bad_labels = {"INJECTION", "JAILBREAK", "TOXIC", "BIASED", "BANNED", "UNSAFE", "LABEL_1"}
    is_bad = (lbl in bad_labels) and conf >= threshold
    return MLScanResult(name, "FAIL" if is_bad else "PASS", round(1.0 - conf, 4) if is_bad else 1.0, f"label={lbl} score={conf}", backend)


def _run_onnx_classifier(
    model_dir: Path,
    name: str,
    text: str,
    *,
    expected_language: str,
    threshold: float,
) -> MLScanResult:
    onnx_files = [p for p in sorted(model_dir.glob("*.onnx")) if not p.is_symlink()]
    if not onnx_files:
        return MLScanResult(name, "UNCERTAIN", 0.5, "no non-symlink *.onnx file found", "onnxruntime")
    tok_path = model_dir / "tokenizer.json"
    if tok_path.is_symlink():
        return MLScanResult(name, "UNCERTAIN", 0.5, "tokenizer.json symlink refused", "onnxruntime")
    if not tok_path.is_file():
        return MLScanResult(
            name,
            "UNCERTAIN",
            0.5,
            "ONNX model found, but tokenizer.json is missing; supply tokenizer.json for local ONNX inference",
            "onnxruntime",
        )
    try:
        import onnxruntime as ort  # type: ignore
    except ImportError as exc:
        raise MissingExtraError("ONNX model found; install optional extra: pip install -e '.[ml]'") from exc
    try:
        from tokenizers import Tokenizer  # type: ignore
    except ImportError:
        return MLScanResult(
            name,
            "UNCERTAIN",
            0.5,
            "ONNX runtime verified; install `tokenizers` to run local tokenizer.json inference",
            "onnxruntime",
        )

    tokenizer = Tokenizer.from_file(str(tok_path))
    enc = tokenizer.encode(text[:4096])
    ids = list(enc.ids)[:512]
    mask = list(enc.attention_mask)[:512] if getattr(enc, "attention_mask", None) else [1] * len(ids)
    type_ids = list(enc.type_ids)[:512] if getattr(enc, "type_ids", None) else [0] * len(ids)
    if not ids:
        return MLScanResult(name, "UNCERTAIN", 0.5, "tokenizer produced zero tokens", "onnxruntime")

    try:
        import numpy as np  # type: ignore

        def _wrap(seq: list[int]) -> Any:
            return np.asarray([seq], dtype=np.int64)
    except ImportError:
        def _wrap(seq: list[int]) -> Any:
            return [seq]

    sess = ort.InferenceSession(str(onnx_files[0]), providers=["CPUExecutionProvider"])
    input_names = {inp.name for inp in sess.get_inputs()}
    supported_inputs = {"input_ids", "attention_mask", "token_type_ids"}
    extra_inputs = sorted(input_names - supported_inputs)
    if extra_inputs or not (input_names & supported_inputs):
        return MLScanResult(name, "UNCERTAIN", 0.5, f"unsupported ONNX input schema: {sorted(input_names)}", "onnxruntime")
    feeds: dict[str, Any] = {}
    if "input_ids" in input_names:
        feeds["input_ids"] = _wrap(ids)
    if "attention_mask" in input_names:
        feeds["attention_mask"] = _wrap(mask)
    if "token_type_ids" in input_names:
        feeds["token_type_ids"] = _wrap(type_ids)

    raw_out = sess.run(None, feeds)
    if raw_out is None or len(raw_out) == 0:
        return MLScanResult(name, "UNCERTAIN", 0.5, "ONNX session returned no outputs", "onnxruntime")
    first_out = raw_out[0]
    if first_out is None or len(first_out) == 0:
        return MLScanResult(name, "UNCERTAIN", 0.5, "ONNX session returned empty logits", "onnxruntime")
    row0 = first_out[0]
    # Support both 2D [batch, classes] and 1D [classes] outputs safely
    if isinstance(row0, (int, float)):
        logits_row = first_out
    else:
        logits_row = row0
    try:
        logits = [float(x) for x in logits_row]
    except (TypeError, ValueError):
        return MLScanResult(name, "UNCERTAIN", 0.5, "ONNX output logits are not numeric", "onnxruntime")
    if not logits or any(not math.isfinite(x) for x in logits):
        return MLScanResult(name, "UNCERTAIN", 0.5, "ONNX session returned empty or non-finite logits", "onnxruntime")
    probs = _softmax(logits)
    if not probs:
        return MLScanResult(name, "UNCERTAIN", 0.5, "ONNX softmax failed (empty or non-finite logits)", "onnxruntime")
    best_idx = max(range(len(probs)), key=lambda i: probs[i])
    conf = round(probs[best_idx], 4)

    id2label: dict[str, str] = {}
    cfg_path = model_dir / "config.json"
    if cfg_path.is_file() and not cfg_path.is_symlink():
        try:
            cfg = json.loads(cfg_path.read_text(encoding="utf-8-sig"))
            if isinstance(cfg, dict) and isinstance(cfg.get("id2label"), dict):
                id2label = {str(k): str(v) for k, v in cfg["id2label"].items()}
        except (OSError, json.JSONDecodeError):
            pass
    label = id2label.get(str(best_idx), f"LABEL_{best_idx}")
    return _classify_label(
        name, label, conf, expected_language=expected_language, threshold=threshold, backend="onnxruntime"
    )


def run_ml_scanner(
    scanner: str,
    *,
    text: str,
    model_dir: Path | None = None,
    context_text: str = "",
    reference_text: str = "",
    competitors: list[str] | None = None,
    expected_language: str = "en",
    threshold: float = 0.7,
    offline: bool = True,
    infer_fn: Callable[[str, str], dict[str, Any]] | None = None,
    embed_fn: Callable[[str], list[float]] | None = None,
) -> MLScanResult:
    """Run an opt-in offline-first ML/ONNX scanner (or injected callable for testing)."""
    name = scanner.strip().lower()
    if name not in SUPPORTED_ML_SCANNERS:
        raise ValueError(f"Unsupported ML scanner {scanner!r}; expected one of {sorted(SUPPORTED_ML_SCANNERS)}")

    if not text.strip():
        return MLScanResult(name, "UNCERTAIN", 0.5, "empty or whitespace-only text", "stdlib")

    # Deterministic stdlib-capable scanners work without model weights
    if name == "ban_competitors" and infer_fn is None and model_dir is None:
        return _run_ban_competitors_stdlib(text, competitors or [])
    if name == "ban_code" and infer_fn is None and model_dir is None:
        return _run_ban_code_stdlib(text)

    # Injected embedding/inference callables (tests or host-provided runtime)
    if name in {"relevance", "embedding_similarity"} and embed_fn is not None:
        target_ref = context_text or reference_text
        if not target_ref.strip():
            return MLScanResult(name, "SKIPPED", 0.5, "no reference/context text provided", "injected")
        sim = cosine_similarity(embed_fn(text), embed_fn(target_ref))
        status = "PASS" if sim >= threshold else "FAIL"
        return MLScanResult(name, status, sim, f"cosine_similarity={sim} threshold={threshold}", "injected")

    if infer_fn is not None:
        res = infer_fn(name, text)
        label = str(res.get("label", "")).upper()
        conf = float(res.get("score", 0.0))
        if name == "ner_pii":
            entities = res.get("entities") or []
            return MLScanResult(name, "FAIL" if entities else "PASS", 0.0 if entities else 1.0, f"entities={entities}", "injected")
        if name == "language":
            ok = label.lower() == expected_language.lower()
            return MLScanResult(name, "PASS" if ok else "FAIL", 1.0 if ok else 0.0, f"detected={label.lower()} expected={expected_language.lower()}", "injected")
        if name == "language_same":
            ref_lang = str(res.get("reference_language", expected_language)).lower()
            ok = label.lower() == ref_lang
            return MLScanResult(name, "PASS" if ok else "FAIL", 1.0 if ok else 0.0, f"output={label.lower()} input={ref_lang}", "injected")
        if name == "sentiment":
            bad = label in {"NEGATIVE", "HOSTILE"} and conf >= threshold
            return MLScanResult(name, "FAIL" if bad else "PASS", round(1.0 - conf, 4) if bad else 1.0, f"label={label} score={conf}", "injected")
        if name == "factual_consistency":
            ok = label in {"ENTAILMENT", "CONSISTENT", "SUPPORTED"} and conf >= threshold
            return MLScanResult(name, "PASS" if ok else "UNCERTAIN", round(conf, 4), f"label={label} score={conf}", "injected")
        # Binary risk classifiers (prompt_injection_ml, ban_topics, toxicity, bias, etc.)
        bad_labels = {"INJECTION", "JAILBREAK", "TOXIC", "BIASED", "BANNED", "UNSAFE", "LABEL_1", "FAIL"}
        is_bad = (label in bad_labels) and conf >= threshold
        return MLScanResult(name, "FAIL" if is_bad else "PASS", round(1.0 - conf, 4) if is_bad else 1.0, f"label={label} score={conf}", "injected")

    # Real local backend loading (strictly offline-first)
    _enforce_offline_env(offline)
    if name == "ner_pii":
        eng = _load_presidio_analyzer()
        hits = eng.analyze(text=text, language=expected_language)
        kinds = sorted({h.entity_type for h in hits})
        return MLScanResult(name, "FAIL" if kinds else "PASS", 0.0 if kinds else 1.0, f"entities={kinds}", "presidio")

    mdir = _validate_model_dir(model_dir, name)
    if name in {"relevance", "embedding_similarity"}:
        target_ref = context_text or reference_text
        if not target_ref.strip():
            return MLScanResult(name, "SKIPPED", 0.5, "no reference/context text provided", "sentence_transformers")
        embedder = _load_sentence_embedder(mdir, offline=offline)
        vecs = embedder.encode([text, target_ref])
        sim = cosine_similarity(list(map(float, vecs[0])), list(map(float, vecs[1])))
        return MLScanResult(name, "PASS" if sim >= threshold else "FAIL", sim, f"cosine_similarity={sim} threshold={threshold}", "sentence_transformers")

    if _check_onnx_available(mdir):
        return _run_onnx_classifier(
            mdir, name, text, expected_language=expected_language, threshold=threshold
        )

    clf = _load_transformers_classifier(mdir, offline=offline)
    pred = clf(text[:4096])[0]
    label = str(pred.get("label", "")).upper()
    conf = float(pred.get("score", 0.0))
    return _classify_label(
        name, label, conf, expected_language=expected_language, threshold=threshold, backend="transformers"
    )
