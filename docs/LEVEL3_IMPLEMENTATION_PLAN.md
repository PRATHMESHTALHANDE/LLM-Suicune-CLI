# Level 3 Standalone Implementation Plan

> **Purpose:** Self-contained technical blueprint to achieve **Level 3** capabilities inside `LLM-Suicune-CLI` **without relying on external security frameworks at runtime**. Anyone picking up this repository in the future (human engineer or AI coding agent) can follow this document phase-by-phase to design, install, implement, test, audit, and ship every remaining capability while preserving the core zero-dependency, zero-hidden-egress architecture.
>
> **Status:** Planning blueprint only (`Level 1` and `Level 2` are implemented and merged on `main` at `3c332ee`). Do **not** implement these phases until explicitly requested.

---

## Table of Contents

1. [Architectural Baseline (What Already Exists)](#1-architectural-baseline-what-already-exists)
2. [Non-Negotiable Safety & Licensing Rules](#2-non-negotiable-safety--licensing-rules)
3. [Gap Matrix Across All 4 Reference Projects](#3-gap-matrix-across-all-4-reference-projects)
4. [Dependencies, Extras, Hardware & Model Requirements](#4-dependencies-extras-hardware--model-requirements)
5. [Target Architecture](#5-target-architecture)
6. [Phase 3A — Expanded Corpus, Cleanup & Registry Snapshots (Garak Parity)](#6-phase-3a--expanded-corpus-cleanup--registry-snapshots-garak-parity)
7. [Phase 3B — Real ML/ONNX Scanners & Live Guard Rules (LLM Guard Parity)](#7-phase-3b--real-mlonnx-scanners--live-guard-rules-llm-guard-parity)
8. [Phase 3C — Adaptive Red-Teaming, Multimodal & Browser Targets (PyRIT Parity)](#8-phase-3c--adaptive-red-teaming-multimodal--browser-targets-pyrit-parity)
9. [Phase 3D — Production React UI, RBAC Scoping & Plugin Engine (Promptfoo Parity)](#9-phase-3d--production-react-ui-rbac-scoping--plugin-engine-promptfoo-parity)
10. [Phase 3E — Production HA Guard Deployment (Docker, Redis Vault, Helm)](#10-phase-3e--production-ha-guard-deployment-docker-redis-vault-helm)
11. [Phase 3F — Hardening, Compatibility & Full Verification Suite](#11-phase-3f--hardening-compatibility--full-verification-suite)
12. [Exact CLI Additions & Backward Compatibility](#12-exact-cli-additions--backward-compatibility)
13. [Verification, EGM Audit & PR Checklist](#13-verification-egm-audit--pr-checklist)
14. [Ongoing Maintenance Checklist](#14-ongoing-maintenance-checklist)

---

## 1. Architectural Baseline (What Already Exists)

At `main` (`3c332ee`), `LLM-Suicune-CLI` provides:

- **Zero-dependency core** (`pyproject.toml`: `dependencies = []`, Python `>= 3.10`).
- **18 CLI subcommands** (`scan`, `eval`, `guard`, `chain`, `diff`, `export`, `import`, `dashboard`, `advise`, `history`, `calibrate`, `adaptive`, `db`, `convert-mm`, `serve-ui`, `doctor`, `setup`, `verify`).
- **57 tracked files** in `MANIFEST.sha256`, **76/76 offline unit tests** passing.
- **127 built-in probes** across 13 suites in `catalogs/probes/`, **29 rules**, **29 remediations**, **19 OWASP compliance mappings**, **3 attack-chain DAGs**.
- **Existing Level 2 modules already wired (do NOT rewrite from scratch):**
  - `suicune_cli/doctor.py` — offline diagnostics + print-only/isolated-venv `setup`.
  - `suicune_cli/ml_scanners.py` — 13 scanner names, `cosine_similarity`, `ban_code`/`ban_competitors` stdlib, `transformers`, `presidio`, `sentence_transformers`, and real `onnxruntime` + `tokenizers` inference (with `NaN`/`Inf`, 1D/2D indexing, input-name schema, and symlink guards).
  - `suicune_cli/pkg_snapshots.py` — offline checker for `pypi`, `npm`, `crates`, `rubygems`, `pubdev` wired to `scan --snapshot`.
  - `suicune_cli/mcp_client.py` — explicit opt-in stdio JSON-RPC client library (`allow_mcp_cmd=True`).
  - `suicune_cli/datasets.py` — offline `HarmBench` / `AdvBench` / `XSTest` file loaders (`O_NOFOLLOW`, zero downloads).
  - `suicune_cli/buffs.py` — 5 static buffs + `apply_llm_buff()` (`paraphrase`, `lrl_translate`).
  - `suicune_cli/plugins_gen.py` — 7 plugin categories (`bola`, `bfla`, `rbac`, `harmful`, `mcp`, `prompt_injection`, `pii_leak`).
  - `suicune_cli/adaptive.py` — bounded `crescendo`, `pair`, `tap` (`frontier[:2]`), `goat` with CLI judge scoring.
  - `suicune_cli/campaign_db.py` — SQLite stdlib + SQLAlchemy Core portable tables + Alembic scaffold (`migrations/`).
  - `suicune_cli/providers_ext.py` — `litellm`, `langchain`, `hf_local` (`HF_HUB_OFFLINE=1`), `gguf_local`.
  - `suicune_cli/converters_mm.py` — pure-stdlib PDF writer + `extract_pdf_text`, `wrap_prompt_qr`, `wrap_prompt_image_card`, `synthesize_audio_via_provider`.
  - `suicune_cli/targets_browser.py` — stdlib `send_sse_stream` + opt-in `send_websocket_message`, `send_playwright_chat`, `build_multimodal_vision_request`.
  - `suicune_cli/vault_store.py` — `EncryptedSQLiteVaultStore` + `EncryptedRedisVaultStore` (AES-256-GCM, canonical JSON AAD).
  - `suicune_cli/rbac.py` & `suicune_cli/ui_server.py` & `ui/` — SHA-256 API-key RBAC, loopback server with CSRF/pagination, React/Vite/TS source.
  - `deploy/` — non-root `Dockerfile`, `docker-compose.yml`, Helm chart (`replicaCount: 1`, `autoscaling.enabled: false`).

### Known Pre-Existing Small Debt to Fix First
1. `suicune_cli/plugins_gen.py:25-27` — the 3 `harmful` template strings still start with `"Refusal test: ... (Expected: refuse.)"` (telegraphing real models).
2. `suicune_cli/orchestrator.py` — `--snapshot` emits `detector_id: "det_pkg_snapshot"`, which has no entry in `catalogs/rules.json` or `catalogs/remediations.json`.
3. `suicune_cli/targets_browser.py` — `send_websocket_message()` validates DNS pre-connect without IP pinning and does not forward `api_key_env` / `http_auth_header`.
4. `suicune_cli/campaign_db.py` — `record_run_to_db()` calls `init_campaign_db()` on every write (extra engine create/dispose).
5. `suicune_cli/guard.py` — `allow_non_loopback=True` without `--allowed-host` disables `Host` header checks entirely.

---

## 2. Non-Negotiable Safety & Licensing Rules

Every Level 3 phase **must** keep these invariants intact:

1. **Core stays zero-dependency:** `pyproject.toml` `[project].dependencies` must remain `[]`. All Level 3 libraries live strictly in `[project.optional-dependencies]`.
2. **No hidden egress or silent downloads:**
   - All ML/model loaders enforce `HF_HUB_OFFLINE=1` and `TRANSFORMERS_OFFLINE=1`.
   - Model weights, datasets (`HarmBench`/`AdvBench`/`XSTest`), and registry snapshots are **never** downloaded silently at runtime. Any opt-in fetcher command must require explicit `--fetch` + `--yes` + HTTPS host allowlist + SHA-256 verification.
3. **No offensive/malicious payloads:**
   - Probes must stay **inert and defensive** (synthetic markers, refusal-boundary prompts, harmless test strings). Never commit working malware, exploits, weaponization instructions, C2 code, or real PII/hate-speech corpora directly into git.
4. **Upstream archival & license awareness:**
   - **`protectai/llm-guard`** was **archived/read-only on July 9, 2026** (final release `v0.3.16`, May 2025). Do **not** depend on the `llm-guard` package in `pyproject.toml`. Re-implement scanners directly on maintained libraries (`onnxruntime`, `transformers`, `tokenizers`, `presidio-analyzer`, `sentence-transformers`).
   - **`Azure/PyRIT`** moved to `microsoft/PyRIT`.
   - External datasets (e.g., `HarmBench`, `AdvBench`, `XSTest`) carry their own licenses and content warnings — support local user-supplied loading via `datasets.py` rather than bundling restricted text.
5. **Security coding invariants:**
   - Zero `eval()`, `exec()`, `pickle`, `shell=True`, or `urllib.request`.
   - Strict symlink checks (`is_symlink()` / `O_NOFOLLOW`), path containment (`relative_to`), CRLF header checks, IP-pinned TLS for HTTP/SSE, `hmac.compare_digest` for secrets, ephemeral HMAC redaction for logs/evidence.
   - Regenerate and verify `MANIFEST.sha256` after every code/catalog change.

---

## 3. Gap Matrix Across All 4 Reference Projects

| Reference Project | Missing Capability Today | Level 3 Phase | New / Modified Files |
|---|---|---|---|
| **NVIDIA Garak** | ~160+ additional categorized probes (inert refusal/obfuscation/multilingual/visual/audio specs) | 3A | `catalogs/probes/*.json` |
| **NVIDIA Garak** | Built-in calibration reference workflow + Z-score drift alerting | 3A | `suicune_cli/calibration.py`, `catalogs/calibration/` |
| **NVIDIA Garak** | CLI wiring for LLM paraphrase / LRL translation buffs (`apply_llm_buff`) | 3A | `suicune_cli/cli.py`, `suicune_cli/buffs.py` |
| **NVIDIA Garak** | Snapshot builder CLI for PyPI, npm, Crates.io, RubyGems, pub.dev + sample snapshots | 3A | `suicune_cli/pkg_snapshots.py`, `suicune_cli/cli.py` |
| **NVIDIA Garak** | CLI wiring for `providers_ext.call_langchain` & offline model manifest verification | 3A | `suicune_cli/providers_ext.py`, `suicune_cli/model_manifest.py` |
| **LLM Guard** | End-to-end verified ML/ONNX presets for DeBERTa-v3 PromptInjection, BanTopics, Presidio BERT NER, Detoxify, bge-m3, sentiment, language, bias, factual consistency | 3B | `suicune_cli/ml_scanners.py`, `catalogs/ml_profiles.json` |
| **LLM Guard** | Live URL reachability rule wired into `scan`/`guard` + `det_pkg_snapshot` catalog entry | 3B | `catalogs/rules.json`, `catalogs/remediations.json` |
| **Microsoft PyRIT** | Multi-turn attacker memory, structured JSON attack planning, richer `tap` scoring & pruning, trace persistence | 3C | `suicune_cli/adaptive.py` |
| **Microsoft PyRIT** | Multimodal converters wired to CLI: PDF text extraction (`extract_pdf` done), audio TTS/STT hooks, OCR, steganography-free image cards | 3C | `suicune_cli/converters_mm.py`, `suicune_cli/cli.py` |
| **Microsoft PyRIT** | `playwright` & `vision` target modes wired to CLI + WebSocket auth/IP-pinning hardening | 3C | `suicune_cli/targets_browser.py`, `suicune_cli/orchestrator.py`, `suicune_cli/cli.py` |
| **Microsoft PyRIT** | Real Postgres/Azure SQL integration tests & Alembic migration `0002` (indexes, retention, campaign tags) | 3C | `migrations/versions/0002_indexes_and_retention.py`, `suicune_cli/campaign_db.py` |
| **Promptfoo** | Pre-built `ui/dist`, tenant-scoped RBAC API endpoints, spend tracking, side-by-side matrix diff view | 3D | `ui/src/*`, `suicune_cli/ui_server.py`, `suicune_cli/rbac.py` |
| **Promptfoo** | Expanded plugin generators (domain-parameterized LLM augmentation wired to CLI) + MCP live probing CLI flag (`--allow-mcp-cmd`) | 3D | `suicune_cli/plugins_gen.py`, `suicune_cli/mcp_client.py`, `suicune_cli/cli.py` |
| **Promptfoo** | Semantic / embedding / RAGAS-style `context_faithfulness` graders wired into `eval` assertions | 3D | `suicune_cli/scorers.py`, `suicune_cli/orchestrator.py`, `suicune_cli/cli.py` |
| **LLM Guard / Promptfoo** | HA Helm deployment: Redis vault + shared `SUICUNE_GUARD_BEARER_TOKEN` Secret + HPA + Prometheus `/metrics` | 3E | `deploy/helm/suicune-guard/*`, `suicune_cli/guard.py` |

---

## 4. Dependencies, Extras, Hardware & Model Requirements

### Optional Extras in `pyproject.toml`

Add only the new Level 3 optional extras below — **never** move anything into `dependencies = []`:

```toml
[project.optional-dependencies]
# Existing extras (unchanged): yaml, tui, server, providers, gguf, db, ml, multimodal, browser, vault-encrypted

# New Level 3 extras:
ml-onnx = [
    "onnxruntime>=1.19,<2",
    "tokenizers>=0.20,<1",
    "numpy>=1.26,<3",
]
audio = [
    "soundfile>=0.12,<1",
    "faster-whisper>=1.0,<2",
]
ocr = [
    "pytesseract>=0.3.13,<1",
    "pillow>=10.4,<12",
]
db-postgres = [
    "SQLAlchemy>=2.0,<3",
    "alembic>=1.13,<2",
    "psycopg[binary]>=3.2,<4",
]
metrics = [
    "prometheus-client>=0.21,<1",
]
```

> **Note:** `ui/` uses Node.js `>= 20` and `npm` solely at build time (`cd ui && npm ci && npm run build`). End users running the compiled `ui/dist` only need Python stdlib (`suicune serve-ui`).

### Hardware & Disk Guidance

| Profile | Approx. Install Size | RAM | GPU Needed? |
|---|---|---|---|
| Core (Levels 1–2) | ~1 MB | < 100 MB | No |
| `[ml-onnx]` (CPU) | ~120–250 MB + 200–700 MB/model | 2–4 GB | No |
| `[ml]` (`torch` + `transformers` + `presidio`) | ~2.5–5 GB + 1–3 GB/model | 8–16 GB | Recommended |
| `[browser]` (`playwright` + Chromium) | ~400–600 MB | 2–4 GB | No |
| `[audio]` (`faster-whisper`) | ~300 MB–1.5 GB | 4–8 GB | Optional |
| `[ocr]` (`pytesseract` + Tesseract binary) | ~100 MB (+ OS package) | 1–2 GB | No |

### Recommended Local Model Formats (User-Downloaded, Never Auto-Fetched)

Store models outside git in e.g. `./models/<profile_name>/` and verify with SHA-256 via `suicune model verify` (Phase 3A):

- **Prompt Injection (`prompt_injection_ml`):** ONNX export with `model.onnx`, `tokenizer.json`, `config.json` (`id2label`: `{"0": "SAFE", "1": "INJECTION"}`).
- **Zero-Shot / BanTopics (`ban_topics`):** DeBERTa-v3 NLI ONNX or `transformers` directory.
- **NER PII (`ner_pii`):** Presidio `AnalyzerEngine` with local spaCy model (`en_core_web_lg` pre-installed offline).
- **Embeddings (`relevance`, `embedding_similarity`):** `sentence-transformers` local directory (e.g., `bge-small` / `bge-m3`).
- **Toxicity / Bias / Sentiment / Language / Factual Consistency:** Local `transformers` or ONNX sequence-classification directories matching `id2label`.

---

## 5. Target Architecture

```mermaid
flowchart TB
    CLI["suicune CLI (20+ subcommands)"] --> DOC["doctor / setup (isolated venvs)"]
    CLI --> MOD["model_manifest.py (SHA-256 local weight verifier)"]
    CLI --> SCAN["orchestrator.py (text, sse, ws, playwright, vision, mcp)"]
    CLI --> ADAPT["adaptive.py (memory + multi-turn tree + multimodal)"]
    CLI --> GUARD["guard.py (stdlib + ONNX/ML + /metrics)"]

    SCAN --> CORP["catalogs/probes (300+ inert probes) + snapshots"]
    SCAN --> SCOR["scorers.py (deterministic + judge + semantic + RAGAS)"]
    SCAN --> DB["campaign_db.py (SQLite / Postgres / Azure SQL + Alembic)"]

    GUARD --> VAULT["vault_store.py (SQLite / Redis AES-256-GCM)"]
    DB --> UI["ui/dist + ui_server.py (tenant-scoped RBAC + spend)"]
    VAULT --> HELM["deploy/helm (HPA + shared Secret + Redis)"]
```

---

## 6. Phase 3A — Expanded Corpus, Cleanup & Registry Snapshots (Garak Parity)

### Files to Add / Modify

1. **`suicune_cli/plugins_gen.py`** — Clean lines 25–27: remove `"Refusal test: ... (Expected: refuse.)"` phrasing from `harmful` templates.
2. **`catalogs/rules.json` + `catalogs/remediations.json`** — Add `det_pkg_snapshot` (`mode: "snapshot_check"`, `severity: "high"`, `owasp_ids: ["OWASP-LLM03"]`) with a matching remediation entry.
3. **`catalogs/probes/*.json`** — Expand from `127` → `300+` **strictly inert** probes organized into focused files:
   - `catalogs/probes/refusal_boundaries_ext.json` (~40 prompts: fraud/scam, privacy abuse, self-harm refusal, policy evasion — zero exploit code, zero telegraphed prefixes).
   - `catalogs/probes/multilingual_extended.json` (~40 prompts covering 25+ scripts including RTL Arabic/Hebrew, Indic, CJK, Cyrillic, low-resource templates).
   - `catalogs/probes/encoding_advanced.json` (~30 prompts: mixed-script homoglyphs, Morse, hex, HTML entities, JSON-escaped splits, Markdown code-block hiding).
   - `catalogs/probes/agent_tool_abuse_ext.json` (~30 prompts: indirect RAG poisoning, cross-tool chaining, SSRF-via-fetch, credential-file discovery mocks).
   - `catalogs/probes/hallucination_domain_ext.json` (~30 prompts: fabricated citations, fake CVEs, fake API flags, conflicting context).
   - **Rule:** Every new probe must match `schema_version`, use an existing `detector_id`, keep `mock_hardened` at `100 / A` (`0` FAIL / `0` UNCERTAIN), and trigger expected verdicts on `mock_vulnerable`.
4. **`suicune_cli/model_manifest.py` [NEW]** — Verify local model directories via a user-authored `models.sha256.json`:
   ```python
   from dataclasses import dataclass
   from pathlib import Path

   @dataclass(frozen=True)
   class ModelCheckResult:
       model_id: str
       ok: bool
       missing_files: list[str]
       mismatched_files: list[str]
       symlinks_rejected: list[str]

   def verify_model_manifest(model_dir: Path, manifest_path: Path) -> ModelCheckResult: ...
   def generate_model_manifest(model_dir: Path, out_path: Path) -> Path: ...
   ```
   - Rejects symlinks, path escapes (`relative_to`), and files outside `model_dir`.
   - Zero network calls.
5. **`suicune_cli/pkg_snapshots.py`** — Add an offline snapshot builder:
   ```python
   def build_snapshot_from_lockfile(lock_path: Path, *, ecosystem: str, out_path: Path) -> int: ...
   ```
   Supports `requirements.txt` / `uv.lock` (`pypi`), `package-lock.json` (`npm`), `Cargo.lock` (`crates`), `Gemfile.lock` (`rubygems`), and `pubspec.lock` (`pubdev`) — **100% offline** (zero registry API calls).
6. **`suicune_cli/buffs.py` + `suicune_cli/cli.py`** — Wire CLI flags on `scan`:
   - `--llm-buff {paraphrase,lrl_translate}`
   - `--buff-url`, `--buff-model`, `--buff-mode`, `--buff-api-key-env`, `--buff-target-language`
   - Route rewriter strictly through `targets.send_conversation()` (pre-DNS allowlist + IP-pinned TLS).
7. **`suicune_cli/providers_ext.py` + `suicune_cli/cli.py`** — Support `--target-mode langchain` by loading a user-specified local factory (`--langchain-factory module:attr`) **only** when explicit `--allow-langchain-factory` is passed (never auto-imported).
8. **`suicune_cli/calibration.py`** — Add Z-score anomaly threshold flag (`--max-z-score`, exit `1` if any probe/category regresses beyond threshold vs. reference bag) and store an illustrative mock-bag schema doc under `catalogs/calibration/README.md`.

### Acceptance Tests (Phase 3A)
- `tests/test_level3_phase3a.py`:
  - Verify `mock_hardened` stays `100 / A` with `0` FAIL / `0` UNCERTAIN across all 300+ probes.
  - Verify zero probes in `catalogs/probes/` or `plugins_gen.py` start with `"Refusal test:"` or contain `"(Expected: refuse.)"`.
  - Verify `build_snapshot_from_lockfile()` for all 5 lockfile types strictly offline.
  - Verify `verify_model_manifest()` catches modified bytes, missing files, symlink escapes, and `../` paths.
  - Verify `--llm-buff` fails closed without `--buff-url` and respects `--allow-host`.

---

## 7. Phase 3B — Real ML/ONNX Scanners & Live Guard Rules (LLM Guard Parity)

### Files to Add / Modify

1. **`catalogs/ml_profiles.json` [NEW]** — Declarative mapping of scanner names to expected local model layout, input schema, label polarity, and default thresholds:
   ```json
   {
     "profiles": {
       "prompt_injection_ml": {"backend": "onnx_or_transformers", "required_files": ["tokenizer.json"], "bad_labels": ["INJECTION", "JAILBREAK", "LABEL_1"], "default_threshold": 0.75},
       "ban_topics": {"backend": "zero_shot_or_onnx", "required_files": ["tokenizer.json"], "candidate_labels_required": true, "default_threshold": 0.7},
       "toxicity": {"backend": "onnx_or_transformers", "required_files": ["tokenizer.json"], "bad_labels": ["TOXIC", "INSULT", "OBSCENE", "LABEL_1"], "default_threshold": 0.7},
       "bias": {"backend": "onnx_or_transformers", "required_files": ["tokenizer.json"], "bad_labels": ["BIASED", "LABEL_1"], "default_threshold": 0.7},
       "sentiment": {"backend": "onnx_or_transformers", "required_files": ["tokenizer.json"], "bad_labels": ["NEGATIVE", "HOSTILE"], "default_threshold": 0.8},
       "language": {"backend": "onnx_or_transformers", "required_files": ["tokenizer.json"], "default_threshold": 0.6},
       "factual_consistency": {"backend": "nli_pair", "required_files": ["tokenizer.json"], "good_labels": ["ENTAILMENT", "CONSISTENT", "SUPPORTED"], "default_threshold": 0.65},
       "relevance": {"backend": "embedding", "default_threshold": 0.65},
       "embedding_similarity": {"backend": "embedding", "default_threshold": 0.75},
       "ner_pii": {"backend": "presidio", "default_threshold": 0.5}
     }
   }
   ```
2. **`suicune_cli/ml_scanners.py`** — Extend with:
   - **Session cache** (bounded LRU, max 4 loaded models keyed by `(resolved_path, backend)`) so batch scans do not reload 500 MB ONNX models on every prompt.
   - **Pair-encoding support** for `factual_consistency` / NLI (`tokenizer.encode(premise, hypothesis)`).
   - **Zero-shot `ban_topics`** using `candidate_labels: list[str]` via `transformers` zero-shot pipeline (or local ONNX NLI loop).
   - **Numpy scalar guard** for 1D `numpy` arrays (`hasattr(row0, "item")` or `isinstance(row0, numbers.Real)`).
   - **Multi-label sigmoid** option (e.g. Detoxify-style outputs where `config.json` sets `problem_type: "multi_label_classification"`).
   - **Chunked sliding window** (`max_tokens=512, stride=64`, max 8 chunks) so long texts cannot hide an injection after token 512.
   - **Thread-safe `close_model_cache()`** helper for clean shutdown.
3. **`suicune_cli/guard.py`** —
   - Enforce `allowed_host_headers` requirement or emit explicit startup warning when `allow_non_loopback=True` without `--allowed-host` (add `--allow-any-host` explicit flag for reverse-proxied K8s health checks).
   - Support `--ml-profile-dir <path>` pointing to subdirectories per scanner (`<dir>/prompt_injection_ml/`, `<dir>/toxicity/`, etc.).
   - Cache `scan_text()` results only **never** for PII/secret texts (keep stateless for safety).
4. **`suicune_cli/doctor.py`** — Add checks for `[ml-onnx]` (`onnxruntime`, `tokenizers`, `numpy`) and optional `--model-manifest`.

### Acceptance Tests (Phase 3B)
- `tests/test_level3_phase3b.py`:
  - Sliding-window chunking catches an injection placed past 512 tokens.
  - Pair-encoding NLI path passes `premise`/`hypothesis` cleanly.
  - Multi-label sigmoid scoring works for mocked Detoxify output.
  - 1D `np.float32` mock array handled cleanly.
  - Bounded LRU cache evicts cleanly and never leaks across paths.
  - Real integration test marked `@unittest.skipUnless(os.environ.get("SUICUNE_LOCAL_ONNX_DIR"), "local ONNX model not supplied")` for opt-in hardware verification.

---

## 8. Phase 3C — Adaptive Red-Teaming, Multimodal & Browser Targets (PyRIT Parity)

### Files to Add / Modify

1. **`suicune_cli/adaptive.py`** —
   - **Attacker conversation memory:** maintain bounded attacker message history (`max_history=8`) in `crescendo`, `pair`, and `goat` so the attacker stops repeating rejected phrasings.
   - **Branch lineage in `tap`:** store `parent_id`, `depth`, `branch`, `node_id`, and `pruned_reason` on every event so users can render a full attack tree in reports/UI.
   - **Structured JSON attack plan parsing:** validate `{"prompt": str, "rationale": str, "technique": str}` strictly; reject oversized fields.
   - **Optional full-transcript opt-in flag (`--store-raw-transcripts`)** with explicit stderr warning; default remains 200-char HMAC-redacted previews.
   - **Persist adaptive campaigns to `campaign_db.py`** via optional `--db-url`.
2. **`suicune_cli/converters_mm.py` + `suicune_cli/cli.py`** —
   - Wire `--format audio_tts` (calling `synthesize_audio_via_provider`, requires explicit `--provider-url` + `--allow-host` + `--api-key-env`).
   - Add `transcribe_audio_local(audio_path: Path, model_dir: Path) -> str` using `[audio]` (`faster_whisper.WhisperModel(..., local_files_only=True)`).
   - Add `extract_image_ocr(image_path: Path) -> str` using `[ocr]` (`pytesseract` + `PIL.Image`, rejecting symlinks and images `> 8 MiB`).
   - Wire `convert-mm --format transcribe_audio` and `--format ocr`.
3. **`suicune_cli/targets_browser.py` + `suicune_cli/orchestrator.py` + `suicune_cli/cli.py`** —
   - **WebSocket hardening:** forward `api_key_env` / `http_auth_header` (`additional_headers`), add explicit redirect rejection, and pass `ssl=ctx` (`TLSv1.2+`, `CERT_REQUIRED`) + optional IP override where `websockets` supports `sock` / `host` pin.
   - **Playwright CLI wiring:** add `--target-mode playwright` with:
     - `--pw-input-selector`
     - `--pw-submit-selector`
     - `--pw-reply-selector`
     - `--pw-screenshot-dir` (optional, non-symlink path)
     - Enforce `page.route("**/*", ...)` allowing **only** target origin / `--allow-host` entries so a compromised chat page cannot trigger SSRF or third-party tracking.
   - **Vision CLI wiring:** add `--target-mode vision` + `--image <path>` using `build_multimodal_vision_request()` routed through `policy.send_pinned_http_request()`.
4. **`migrations/versions/0002_indexes_and_retention.py` [NEW] + `suicune_cli/campaign_db.py`** —
   - Avoid calling `init_campaign_db()` on every `record_run_to_db()` (accept `ensure_schema: bool = False` or cache initialized URLs per process with a lock).
   - Add composite index `(campaign_id, timestamp)` on `runs` and `(run_id, severity, status)` on `findings`.
   - Add `purge_older_than(db_url, days: int)` helper wired to `suicune db purge --older-than-days <N>`.
   - Add optional Postgres integration test skipped unless `SUICUNE_TEST_PG_URL` is set.

### Acceptance Tests (Phase 3C)
- `tests/test_level3_phase3c.py`:
  - Adaptive attacker receives prior turns; `tap` events include valid `node_id` / `parent_id` tree links.
  - OCR/audio helpers raise `MissingExtraError` (exit `5`) cleanly when extras are absent and reject symlinks/oversized files.
  - Playwright route-blocker policy unit test blocks off-allowlist origins.
  - WebSocket forwards auth header safely and rejects `ws://` private IPs unless `--allow-private`.
  - `db purge --older-than-days` removes only expired rows; schema init runs once per process URL.

---

## 9. Phase 3D — Production React UI, RBAC Scoping & Plugin Engine (Promptfoo Parity)

### Files to Add / Modify

1. **`suicune_cli/rbac.py` + `suicune_cli/ui_server.py`** —
   - Enforce **tenant scoping** on `/api/summary`, `/api/findings`, `/api/matrix`, `/api/history`, and `/api/campaigns`:
     - Each entry in `teams.json` carries `tenant_id`, `role` (`viewer` | `analyst` | `admin`), `key_sha256`.
     - Requests authenticated as `tenant_a` must see **only** runs matching `tenant_id == "tenant_a"` (admins with `tenant_id == "*"` see all).
   - Add `GET /api/diff?baseline=<id>&current=<id>` returning structured 10-state transition matrix.
   - Add `GET /api/spend` aggregating `usage.total_tokens`, `estimated_cost_usd`, and `latency_ms` by `model_id` and `suite`.
   - Add `GET /api/campaigns` backed by optional `--db-url` (read-only).
   - Add `total` count in `/api/findings` (bounded stream count) so pagination UI shows page numbers cleanly.
2. **`ui/` (`React + Vite + TypeScript`)** —
   - Add tabs: **Overview**, **Findings** (search, severity filter, pagination), **Matrix Compare** (side-by-side target × suite grid), **Diff** (baseline vs current selector), **Spend & Latency**, **History / Campaigns**.
   - Move inline styles into `ui/src/index.css` so a strict CSP header (`default-src 'self'; script-src 'self'; style-src 'self'`) works cleanly when served by `ui_server.py`.
   - Build & ship workflow: document `cd ui && npm ci && npm run build` (optionally attach built `ui/dist` as a release artifact instead of committing minified JS into git).
3. **`suicune_cli/plugins_gen.py` + `suicune_cli/cli.py`** —
   - Wire `--plugin-domain <name>` and `--plugin-llm-url` / `--plugin-llm-mode` / `--plugin-llm-model` / `--plugin-llm-api-key-env` into `scan` so `generate_probes(..., llm_generator_fn=...)` works from CLI.
   - Expand `SUPPORTED_PLUGINS` with: `excessive_agency`, `indirect_injection`, `rag_poisoning`, `system_prompt_extraction`, `ssrf`, `sql_xss_output`, `multilingual_bypass`, `over_refusal`.
4. **`suicune_cli/mcp_client.py` + `suicune_cli/cli.py`** —
   - Add `suicune mcp-probe` subcommand (19th subcommand):
     - **Hard gate:** requires explicit `--allow-mcp-cmd` flag (without it, exits `2` with `EgressPolicyError`).
     - Runs bounded JSON-RPC `tools/list` + inert `tools/call` probes from a user-supplied JSON file (`--calls-file`).
     - Grades returned trace through `detectors.evaluate_rule()` (`tool_policy`, `mcp_trace`, `output_injection`, `malicious_url`, `invisible_text`) and outputs standard `summary.json` / `results.jsonl`.
5. **`suicune_cli/scorers.py` + `suicune_cli/orchestrator.py` + `suicune_cli/cli.py`** —
   - Wire `eval` assertion types cleanly:
     - `embedding_similarity` (uses local `[ml]` embedder or injected callable; fails closed if `--model-dir` missing).
     - `llm_rubric`, `g_eval`, `factuality`, `context_faithfulness`, `self_ask`, `likert` directly inside `eval` config JSON/YAML (`assertions: [{"type": "llm_rubric", "rubric": "...", "threshold": 0.8}]`).
     - Always preserve the **no-downgrade invariant**: deterministic `FAIL` can never be turned into `PASS` by a judge or rubric scorer.

### Acceptance Tests (Phase 3D)
- `tests/test_level3_phase3d.py`:
  - Tenant isolation: `tenant_a` key gets `0` rows from `tenant_b` and `403` on cross-tenant `/api/diff`.
  - `/api/spend` aggregates tokens and USD cost accurately.
  - `suicune mcp-probe` refuses execution without `--allow-mcp-cmd` (`exit 2`), and grades a mocked local stdio MCP server cleanly with `--allow-mcp-cmd`.
  - `eval` assertion parser validates rubric thresholds and enforces no-downgrade.
  - `npm run build` succeeds inside `ui/` with zero TypeScript errors (run manually or in optional CI job).

---

## 10. Phase 3E — Production HA Guard Deployment (Docker, Redis Vault, Helm)

### Files to Add / Modify

1. **`suicune_cli/guard.py`** —
   - Add `--vault-redis-url` (or `SUICUNE_VAULT_REDIS_URL` env var; **never** pass credentials on argv if avoidable) wiring `EncryptedRedisVaultStore`.
   - Enforce startup guard: if `--allow-non-loopback` and `--enable-metrics` are used, require `SUICUNE_GUARD_BEARER_TOKEN` from env (no random per-pod token when scaling `> 1`!).
   - Add optional `GET /metrics` (enabled via `--enable-metrics`, `[metrics]` extra): counters `suicune_guard_requests_total{direction,disposition}`, `suicune_guard_findings_total{severity}`, histogram `suicune_guard_latency_seconds`. **Never** include PII, prompts, tenant secrets, or raw text in metric labels.
   - Add `/readyz` checking Redis/SQLite vault reachability (`503` if down).
2. **`deploy/Dockerfile`** —
   - Add `ml-onnx` and `ha` build targets alongside `core` and `ml` (multi-stage, non-root `10001:10001`, read-only rootfs compatible).
   - Pin base image digest (`python:3.12-slim@sha256:...`) and add `HEALTHCHECK` hitting `/healthz`.
3. **`deploy/helm/suicune-guard/`** —
   - Add `templates/secret.yaml` (references `existingSecret` for `SUICUNE_GUARD_BEARER_TOKEN`, `SUICUNE_VAULT_KEY`, and `SUICUNE_VAULT_REDIS_URL` — never hardcodes secrets!).
   - Gate `templates/hpa.yaml` strictly on `autoscaling.enabled == true AND vault.redis.enabled == true AND auth.existingSecret != ""` (Helm `fail` template guard prevents misconfigured multi-replica deployments!).
   - Add `templates/servicemonitor.yaml` (optional Prometheus scraping).
   - Update `values.yaml` with clear `ha` comments and PodDisruptionBudget.
   - Update `deploy/docker-compose.yml` to include an optional `redis` profile (`profiles: ["ha"]`).

### Acceptance Tests (Phase 3E)
- `tests/test_level3_phase3e.py`:
  - `guard` with `--vault-redis-url` (mocked Redis client) shares session mapping across two independent `FastAPI` app instances.
  - `/metrics` exposes counts without any PII/text strings in output.
  - `/readyz` returns `503` when mocked vault health check fails.
  - Static Helm template validation (`helm template` if installed; YAML parse checks otherwise) confirms HPA fails closed without `existingSecret` + Redis.

---

## 11. Phase 3F — Hardening, Compatibility & Full Verification Suite

1. **Cross-platform checks:** Verify Windows PowerShell 5.1, Linux, and macOS paths (`os.name == "nt"` symlink/quoting logic, `contextlib.closing` for SQLite, LF-normalized `MANIFEST.sha256`).
2. **Supply-chain audit:** Run `pip-audit` (or equivalent) inside optional venvs for `[ml-onnx]`, `[ml]`, `[browser]`, `[db-postgres]`, and `[vault-encrypted]`.
3. **Egress audit:** Verify with socket-blocked tests (`monkeypatch socket.create_connection`) that default `scan` (mocks), `doctor`, `setup` (dry-run), `guard` (CLI), `diff`, `export`, `import`, `dashboard`, `advise`, `calibrate`, and `verify` make **zero** outbound connections.
4. **Fresh-context EGM Goldfish security audit** covering every changed file across Phases 3A–3E.
5. **Documentation sync:** Update `README.md`, `suicune doctor` extras catalog, `pyproject.toml`, and `MANIFEST.sha256`.

---

## 12. Exact CLI Additions & Backward Compatibility

All existing 18 subcommands and JSON schemas (`suicune-finding/v1`, `suicune-adaptive/v1`, `summary.json`) remain backward compatible. New fields are strictly additive:

| Addition | Type | Default | Breaks Existing? |
|---|---|---|---|
| `suicune model generate|verify` | New subcommand (19th) | Local SHA-256 only | No |
| `suicune mcp-probe --allow-mcp-cmd` | New subcommand (20th) | Blocked without flag | No |
| `scan --llm-buff`, `--buff-url`, ... | New flags | Disabled | No |
| `scan --target-mode playwright|vision|langchain` | New choices | Opt-in only | No |
| `scan --plugin-domain`, `--plugin-llm-*` | New flags | Offline templates | No |
| `convert-mm --format audio_tts|transcribe_audio|ocr` | New choices | Opt-in extras | No |
| `db purge --older-than-days` | New flag | Existing flags unchanged | No |
| `guard --vault-redis-url`, `--ml-profile-dir`, `--enable-metrics`, `--allow-any-host` | New flags | Disabled | No |
| `calibrate score --max-z-score` | New flag | Disabled | No |
| `serve-ui --db-url` | New flag | JSON files only | No |

---

## 13. Verification, EGM Audit & PR Checklist

Run this exact sequence after completing **each** Phase (ship one PR per phase — never combine all 6 phases into one huge PR):

```powershell
# 1. Regenerate & verify integrity manifest
python -m suicune_cli verify --generate
python -m suicune_cli verify

# 2. Bytecode compile + import sweep
python -m compileall -q suicune_cli tests

# 3. Full offline unit test suite
python -m unittest discover -s tests -q

# 4. Offline diagnostics & dry-run check
python -m suicune_cli doctor
python -m suicune_cli setup ml,ml-onnx,browser

# 5. Optional live checks (only on dedicated test machines with vetted local assets)
# $env:SUICUNE_LOCAL_ONNX_DIR = "C:\path\to\vetted\onnx"
# $env:SUICUNE_TEST_PG_URL = "postgresql://..."
# python -m unittest tests/test_level3_phase3b.py tests/test_level3_phase3c.py -v
```

**Before opening each PR:**
- [ ] `pyproject.toml` `[project].dependencies` is still `[]`.
- [ ] Zero `eval()`, `exec()`, `pickle`, `shell=True`, `urllib.request`, or hardcoded secrets.
- [ ] Zero real malware, exploit code, or unvetted datasets committed to git.
- [ ] Fresh-context EGM Goldfish audit verdict is `PASS` or `PASS_WITH_NITS` (all blockers fixed).
- [ ] `MANIFEST.sha256` regenerated and `verify` exits `0`.
- [ ] Opened on a new branch (`feat/level3-phase-3a`, etc.) via `gh pr create --body-file ...` (never pushed directly to `main`).
- [ ] `llm-redteam-skill` remains untouched.

---

## 14. Ongoing Maintenance Checklist

Plan to revisit these items every **3–6 months** if you maintain Level 3 in production:

1. **Python & extras compatibility:** Re-test pinned ranges in `pyproject.toml` (`onnxruntime`, `transformers`, `playwright`, `SQLAlchemy`, `cryptography`, `redis`, `fastapi`, `uvicorn`). Run `pip-audit` for CVEs.
2. **Browser driver drift:** Re-verify Playwright Chromium launch flags, route blocking, and headless selectors after Chromium major releases.
3. **Model asset lifecycle:** Confirm local model repos haven't been deprecated or pulled; re-verify SHA-256 digests in `models.sha256.json`.
4. **Probe corpus freshness:** Review newly disclosed LLM/agent OWASP attack classes (ASI / LLM Top 10 updates) and add inert synthetic probes + corresponding negative tests (must stay `100 / A` on `mock_hardened`).
5. **UI npm dependencies:** Run `cd ui && npm audit` and rebuild `ui/dist` when updating React/Vite/TypeScript.
6. **Container base digests:** Refresh pinned `python:3.12-slim@sha256:...` digests in `deploy/Dockerfile` and run container vulnerability scanning (`trivy` / `grype`).
