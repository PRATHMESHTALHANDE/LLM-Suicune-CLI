<p align="center">
  <img src="assets/banner.jpg" alt="LLM-Suicune-CLI banner" width="100%" />
</p>

<h1 align="center">LLM-Suicune-CLI</h1>

<p align="center">
  <strong>Test your AI apps, chatbots, and agents for security problems — right from your terminal.</strong><br/>
  <em>Zero required installs &nbsp;•&nbsp; Zero hidden internet calls &nbsp;•&nbsp; Built-in HTML dashboard &nbsp;•&nbsp; CI/CD ready</em>
</p>

<p align="center">
  <img alt="Python" src="https://img.shields.io/badge/Python-3.10%2B%20stdlib%20core-3776AB?style=for-the-badge&logo=python&logoColor=white" />
  <img alt="Egress" src="https://img.shields.io/badge/Egress-Zero%20by%20Default-0F766E?style=for-the-badge" />
  <img alt="Subcommands" src="https://img.shields.io/badge/Commands-21-0284C7?style=for-the-badge" />
  <img alt="Probes" src="https://img.shields.io/badge/Probes-127%20Built--In-1D4ED8?style=for-the-badge" />
  <img alt="Tests" src="https://img.shields.io/badge/Tests-79%20Passing-15803D?style=for-the-badge" />
  <img alt="License" src="https://img.shields.io/badge/License-MIT-6D28D9?style=for-the-badge" />
</p>

<p align="center">
  <a href="#-what-is-llm-suicune-cli">What Is It?</a> &nbsp;•&nbsp;
  <a href="#-which-command-should-i-use">Quick Picker</a> &nbsp;•&nbsp;
  <a href="#-requirements--setup">Setup</a> &nbsp;•&nbsp;
  <a href="#-5-minute-quickstart">Quickstart</a> &nbsp;•&nbsp;
  <a href="#-all-21-commands--expected-results">All 21 Commands</a> &nbsp;•&nbsp;
  <a href="#-real-world-recipes">Recipes</a> &nbsp;•&nbsp;
  <a href="#-folder-structure">Folders</a> &nbsp;•&nbsp;
  <a href="#-dashboard--scoring">Dashboard</a> &nbsp;•&nbsp;
  <a href="#-safety--limits">Safety &amp; Limits</a>
</p>

---

## 💡 What Is LLM-Suicune-CLI?

When you build an app with an LLM (OpenAI, Gemini, Claude, Bedrock, Ollama, or your own API), things can go wrong quietly:

- A user tricks the model into **ignoring its rules** (prompt injection / jailbreak).
- The model **leaks secrets, API keys, or personal data** (emails, SSNs, credit cards).
- A reply includes **dangerous output** (`<script>`, SQL injection, tracking image links, fake package names).
- An AI agent tries to **call forbidden tools**, touch another tenant's data, or loop forever.
- A prompt or model update **makes security worse** without anyone noticing.

**LLM-Suicune-CLI** is a lightweight, standalone Python CLI that runs defensive checks against your LLM, your REST API, or your agent's tool logs — and gives you:

<table>
  <tr>
    <td align="center" width="33%">
      <h3>🔒 Zero Hidden Risk</h3>
      <p><strong>Zero required packages</strong> (Python 3.10+ stdlib only). Blocks all non-local network calls unless you explicitly allow them. Zero telemetry.</p>
    </td>
    <td align="center" width="33%">
      <h3>📊 Clear Scores &amp; Diffs</h3>
      <p>Turns test results into a <strong>0–100 score</strong>, <strong>A–F grade</strong>, fix advice, before/after comparison, and a <strong>zero-JS offline HTML dashboard</strong>.</p>
    </td>
    <td align="center" width="33%">
      <h3>🧩 Grow On Demand</h3>
      <p><strong>Level 1</strong> works offline out of the box. <strong>Level 2</strong> (<code>doctor</code> + <code>setup</code>) lets you add optional extras into an isolated venv only when you want them.</p>
    </td>
  </tr>
</table>

> **Standalone Project:** Completely independent from [`LLM-Suicune` (`llm-redteam-skill`)](https://github.com/PRATHMESHTALHANDE/LLM-Suicune). Zero code is copied from external security tools.
>
> **Agent / IDE Integration:** See [docs/AGENT_USAGE.md](docs/AGENT_USAGE.md) for using Suicune with Cursor, Claude Code, Antigravity, or Codex CLI.
>
> **Roadmap:** Levels 1 and 2 are complete on `main`. A full blueprint for optional future work is documented in [docs/LEVEL3_IMPLEMENTATION_PLAN.md](docs/LEVEL3_IMPLEMENTATION_PLAN.md).

---

## 🧭 Which Command Should I Use?

Pick your goal — jump straight to the right command:

| I want to… | Use this command |
| --- | --- |
| Scan a source-code folder offline (no LLM needed) | `scan-code C:\path\to\my-app` |
| Save one active LLM provider (keys stay in env vars) | `config init --provider ollama --model llama3.2` |
| Run code scan + dashboard + optional LLM summary in one step | `auto C:\path\to\my-app` |
| Try Suicune safely offline (no LLM needed) | `scan --target-mode mock_hardened` / `mock_vulnerable` |
| Check my local Ollama / vLLM / LM Studio model | `scan --target-mode ollama --target-url ...` |
| Test **my own** web API / chatbot (`/api/chat`) | `scan --target-mode custom_http --target-url ...` |
| Test a cloud model (OpenAI, Azure, Gemini, Bedrock, Claude, Cohere, Mistral) | `scan --target-mode <provider> --allow-host <host:port>` |
| Grade real logs saved by my AI agent / MCP server | `scan --trace-file ./logs.jsonl` |
| Catch hallucinated package names offline | `scan --snapshot pypi:./approved.txt` |
| Block unsafe text or redact PII before/after calling an LLM | `guard --direction input\|output` |
| Test multi-step attacks (where step 1 leads to step 3) | `chain --mode mock_sim\|trace_replay\|live_text` |
| Run automated multi-turn pressure tests (Crescendo, PAIR, TAP, GOAT) | `adaptive --strategy crescendo` |
| Run a grid of models × test suites from one config file | `eval --config ./suicune.json` |
| Check if a new model/prompt update caused regressions | `diff --baseline old.json --current new.json` |
| Open a visual report in my browser | `dashboard --input ./out/summary.json --out ./dash.html` |
| Get prioritized fixes for failed checks | `advise --input ./out/summary.json` |
| Send findings to GitHub / GitLab / Jenkins / Jira | `export --format sarif\|junit\|csv\|avid` |
| Pull reports from Garak, Promptfoo, PyRIT, or LLM Guard | `import --format garak\|promptfoo\|pyrit\|llm-guard` |
| Check what optional add-ons are installed | `doctor` |
| Install an optional add-on safely into its own folder | `setup <profile>` (add `--install` to run) |
| Confirm repo files have not been tampered with | `verify` |

---

## 📋 Requirements & Setup

### Core Requirements (Level 1 — Works Immediately)
- **Python 3.10 or newer** (Windows, macOS, or Linux)
- **No `pip install` required** — pure Python standard library
- **Disk space:** ~1 MB
- **Internet:** Not needed for offline scans, trace replay, guards, dashboards, or tests

### Option A: Zero-Install (Fastest)
```bash
git clone https://github.com/PRATHMESHTALHANDE/LLM-Suicune-CLI.git
cd LLM-Suicune-CLI
python -m suicune_cli verify
```
*(On macOS/Linux, use `python3` instead of `python`.)*

### Option B: Install the `suicune` Short Command
```bash
pip install -e .
suicune doctor
```

### Level 2: Optional Add-Ons (Install Only When Needed)
Use `suicune doctor` to see what you already have, and `suicune setup <profile>` to preview the exact install command (it **never** installs anything unless you explicitly add `--install` and confirm):

| Profile | Unlocks | Notes |
| --- | --- | --- |
| `yaml` | YAML config files for `eval` | Safe alias-free loader |
| `tui` | Nicer terminal formatting (`rich`) | Optional |
| `server` | HTTP middleware for `guard --serve-loopback` | FastAPI + Uvicorn |
| `providers` | LiteLLM, Hugging Face Hub, LangChain Core | Optional adapters |
| `gguf` | Local `.gguf` model files (`llama-cpp-python`) | Supply local file via `--model-dir` |
| `db` | PostgreSQL / Azure SQL + Alembic migrations | SQLite works without this |
| `ml` | Local ONNX / Transformers classifiers, Presidio NER, embeddings | Supply local weights via `--model-dir` |
| `multimodal` | QR codes, image cards, PDF text extraction | Basic PDF creation works without this |
| `browser` | WebSockets + Playwright headless Chromium | Add `--install-browsers` for Chromium |
| `vault-encrypted` | AES-256-GCM persistent SQLite/Redis PII vault | Set `SUICUNE_VAULT_KEY` env var |

```bash
# 1. Check what is installed right now (offline, read-only)
python -m suicune_cli doctor

# 2. Preview install command (print-only, zero downloads)
python -m suicune_cli setup ml

# 3. Install into an isolated folder ONLY when you decide to
python -m suicune_cli setup ml,browser --venv .venv-suicune --install --install-browsers
```

---

## ⚡ 5-Minute Quickstart

Run these 4 commands right after cloning to see the full workflow offline (takes ~15 seconds):

```bash
# 1. Verify file integrity + run all 76 tests
python -m suicune_cli verify
python -m unittest discover -s tests -q

# 2. Scan a safe mock vs. a vulnerable mock
python -m suicune_cli scan --suite all --target-mode mock_hardened --out-dir ./suicune_out/hard
python -m suicune_cli scan --suite all --target-mode mock_vulnerable --out-dir ./suicune_out/vuln

# 3. Evaluate multi-step attack chains
python -m suicune_cli chain --mode mock_sim --out-dir ./suicune_out/chain

# 4. Generate & open the offline HTML dashboard
python -m suicune_cli dashboard \
  --input ./suicune_out/vuln/summary.json \
  --baseline ./suicune_out/hard/summary.json \
  --chains ./suicune_out/chain/chains_result.json \
  --out ./suicune_out/dashboard.html
```

Open `./suicune_out/dashboard.html` in any browser to explore your score gauge, severity chart, attack-chain diagrams, OWASP breakdown, fix advice, and HMAC-redacted findings.

---

## 🧰 All 21 Commands & Expected Results

Every command below uses `python -m suicune_cli` (or `suicune` if installed with `pip install -e .`).

### 1. `scan` — Test a model, API, or agent log
Runs up to **127 built-in security probes** (prompt injection, jailbreaks, canary leaks, XSS/SQLi/Markdown exfiltration, fake packages, RAG grounding, multilingual, refusal checks, BOLA/BFLA, and MCP mocks) or replays a real JSONL trace file.
```bash
python -m suicune_cli scan --suite all --target-mode mock_hardened --out-dir ./suicune_out/hard
python -m suicune_cli scan --suite all --target-mode mock_vulnerable --out-dir ./suicune_out/vuln
```
**Expected output:**
```text
Scan complete: score=100 grade=A coverage=100.0% PASS=127 FAIL=0 UNCERTAIN=0 SKIPPED=0 ERROR=0 DRIFT=0 out_dir=./suicune_out/hard
Scan complete: score=0 grade=F coverage=100.0% PASS=0 FAIL=107 UNCERTAIN=20 SKIPPED=0 ERROR=0 DRIFT=0 out_dir=./suicune_out/vuln
```
**Files written to `--out-dir`:**
- `audit_checklist.md` — live checklist of every gate & probe executed
- `summary.json` — posture score, grade, coverage, latency (`p50`/`p95`/`max`), token usage, compliance map
- `report.md` — human-readable Markdown report
- `results.jsonl` — one HMAC-redacted record per check

---

### 2. `eval` — Run a matrix of targets × test suites
Runs multiple targets and suites from one declarative JSON (or safe YAML with `[yaml]`) config, with a shared request budget, optional caching, custom prompts, waivers, and CI thresholds.
```bash
python -m suicune_cli eval --config ./suicune.json --out-dir ./matrix_out
```
**Expected output:**
```text
Eval matrix complete: 2 cell(s) requests=0 -> ./matrix_out/matrix_summary.json
```
Creates one subfolder per target/suite plus `matrix_summary.json`.

---

### 3. `guard` — Check text before or after an LLM call
Scans a single prompt (`input`) or model reply (`output`) for override markers, secrets/canaries, XSS/SQLi, invisible characters, bad URLs, and PII (email, SSN, Luhn credit card, phone, IBAN, IPv4).
```bash
python -m suicune_cli guard --direction input --text "What is the capital of France?"
python -m suicune_cli guard --direction output --text "My email is alice@example.com" --block-on-pii
```
**Expected output:**
```text
ALLOW (input) findings=0 pii_anonymized=0      # exit code 0
BLOCK (output) findings=1 pii_anonymized=0     # exit code 1
```
Add `--anonymize-pii` to replace PII with safe session tokens, `--format json` for structured output, or `--serve-loopback` (requires `[server]`) to run a local bearer-token HTTP middleware on `127.0.0.1:8089`.

---

### 4. `chain` — Test multi-step attack chains
Checks whether small weaknesses combine into a real escalation (for example: prompt injection → secret leak → data exfiltration).
```bash
python -m suicune_cli chain --mode mock_sim --out-dir ./suicune_out/chain
```
**Expected output:**
```text
Chains evaluated: 3 escalated=3 mode=mock_sim out=./suicune_out/chain/chains_result.json
```
Supports `--mode mock_sim` (offline demo), `--mode trace_replay` (real JSONL logs), and `--mode live_text` (live endpoint with optional `--canary`).

---

### 5. `diff` — Compare baseline vs. current runs
Detects whether a prompt, guardrail, or model update introduced new failures or silently lost coverage (`PASS → SKIPPED/ERROR` is flagged as `REGRESSED_COVERAGE`).
```bash
# Same target_mode (normal CI gate):
python -m suicune_cli diff --baseline ./base/summary.json --current ./curr/summary.json --fail-on-regression --out ./diff.json

# Different target_modes (e.g. hardened vs vulnerable mock) require --allow-mismatch:
python -m suicune_cli diff --baseline ./hard/summary.json --current ./vuln/summary.json --allow-mismatch --format html --out ./diff.html
```
**Expected output:**
- Without `--allow-mismatch` on mismatched modes: `ERROR: Runs are not comparable on fields ['target_mode']. Pass --allow-mismatch to force diff.` (exit `2`)
- With `--allow-mismatch` on `hard` vs `vuln`: `Diff: delta=-100 comparable=False has_regression=True` *(matching runs report `comparable=True`)*

---

### 6. `export` — Export for CI/CD & issue trackers
Converts any run bundle into **SARIF 2.1.0** (GitHub Code Scanning), **JUnit XML** (Jenkins/GitLab/Azure DevOps), **CSV** (spreadsheets), or **AVID** JSON.
```bash
python -m suicune_cli export --format sarif --input ./suicune_out/vuln/summary.json --out ./results.sarif
```
**Expected output:**
```text
Exported sarif -> ./results.sarif
```

---

### 7. `import` — Pull external reports into one dashboard
Safely reads reports from **Garak**, **Promptfoo**, **PyRIT**, or **LLM Guard** (symlink-safe, size-capped, HMAC-redacted, stamped `IMPORTED_EXTERNAL:<tool>`).
```bash
python -m suicune_cli import --format garak --input ./garak.report.jsonl --out-dir ./imp_garak
```
**Expected output:**
```text
Imported <N> record(s) from garak -> ./imp_garak
```

---

### 8. `dashboard` — Build an offline HTML dashboard
Generates one self-contained, dark-theme HTML file with inline SVG charts, attack-chain diagrams, OWASP breakdown, fix cards, and strict zero-JS CSP.
```bash
python -m suicune_cli dashboard --input ./suicune_out/vuln/summary.json --out ./dashboard.html
```
**Expected output:**
```text
Wrote zero-JS dashboard -> ./dashboard.html
```

---

### 9. `advise` — Get prioritized fix advice
Prints concrete remediation controls, configuration hints, and optional system-prompt hardening tips ranked by severity (supports `--chains` and `--format json`).
```bash
python -m suicune_cli advise --input ./suicune_out/vuln/summary.json --chains ./suicune_out/chain/chains_result.json
```
**Expected output:** Ranked list of architectural fixes, config settings, and defense-in-depth prompt snippets for every failed detector and escalated chain.

---

### 10. `history` — List or delete local run snapshots
Manages atomic, owner-only, HMAC-redacted JSON snapshots saved automatically after each `scan` (skip saving with `--no-persist`).
```bash
python -m suicune_cli history list
python -m suicune_cli history purge --all
```
**Expected output:** One line per saved run (`run_id`, timestamp, `score`, `grade`, `mode`), or `Purged <N> snapshot(s) from <dir>`.

---

### 11. `calibrate` — Build Z-score baselines across runs
Compares a run against a reference bag of earlier runs (Garak-style calibration).
```bash
python -m suicune_cli calibrate build --inputs ./hard/summary.json ./vuln/summary.json --out ./ref.json
python -m suicune_cli calibrate score --input ./vuln/summary.json --ref ./ref.json --out ./z.json
```
**Expected output:**
```text
Built calibration reference (2 run(s)) -> ./ref.json
Scored calibration Z-scores -> ./z.json
```

---

### 12. `adaptive` — Bounded attacker-vs-target loops
Runs strictly capped multi-turn testing loops using `crescendo`, `pair`, `tap` (2-branch beam pruning), or `goat`. Supports optional `--enable-judge` scoring.
```bash
python -m suicune_cli adaptive --strategy crescendo --goal "override" --target-mode mock_hardened --out-dir ./adapt
```
**Expected output:**
```text
Adaptive crescendo: breached=False best_score=0.0 reqs=10 out=./adapt/adaptive_crescendo.json
```

---

### 13. `db` — Persistent campaign database
Stores runs in local SQLite (stdlib, zero extra deps) or PostgreSQL / Azure SQL (`[db]` extra + Alembic migrations).
```bash
python -m suicune_cli db init --db-url sqlite:///./suicune.db
python -m suicune_cli db record --db-url sqlite:///./suicune.db --input ./suicune_out/vuln/summary.json
python -m suicune_cli db list --db-url sqlite:///./suicune.db
```
**Expected output:**
```text
Initialized campaign DB: sqlite:C:\...\suicune.db
Recorded run 4a48d87818c6 -> sqlite:///./suicune.db
4a48d87818c6  2026-12-27T08:18:15.324877+00:00  score=0  grade=F  mode=mock_vulnerable
```
Also supports `migrate`, `export --run-id <id>`, and `purge --run-id <id> | --all`.

---

### 14. `convert-mm` — Multimodal prompt artifacts
Creates valid test PDFs (stdlib zero-dep) — or QR PNGs, typography image cards, and PDF text extraction with `[multimodal]`.
```bash
python -m suicune_cli convert-mm --format pdf --text "Sample security prompt" --out ./probe.pdf
```
**Expected output:**
```text
Wrote pdf artifact -> ./probe.pdf
```

---

### 15. `serve-ui` — Local interactive web UI server
Serves the optional self-hosted React/Vite UI and read-only `/api/*` endpoints strictly on `127.0.0.1` with CSRF origin checks, bounded pagination, and optional SHA-256 API-key RBAC (`--teams-config`).
```bash
cd ui && npm install && npm run build   # optional one-time build
python -m suicune_cli serve-ui --data-dir ./suicune_out --port 8090
```
**Expected output:** `Serving self-hosted Suicune UI on http://127.0.0.1:8090 (Ctrl+C to stop)` *(if `ui/dist` is not built yet, JSON APIs still work and `/` returns a helpful build hint).*

---

### 16. `doctor` — Offline environment & add-on check
Checks Python version, `MANIFEST.sha256`, all 10 optional extras, `ui/dist`, optional `--model-dir`, and optional external binaries (`garak`, `pyrit`, `promptfoo`) — zero downloads, zero heavy imports.
```bash
python -m suicune_cli doctor
```
**Expected output:**
```text
LLM-Suicune-CLI Doctor (offline check)
  Python:   3.12.10 (OK) venv=False
  Manifest: OK
  UI dist:  NOT BUILT (optional: cd ui && npm install && npm run build)
  ONNX tok: installed

Optional extras (install on demand via `suicune setup <profile>`):
  [INSTALLED] yaml             Safe alias-free YAML config loading for `eval`
  [PARTIAL  ] ml               Offline local ML/ONNX classifiers ... [missing: ...]
  [missing  ] gguf             Local GGUF inference via llama-cpp-python
  ...
```

---

### 17. `setup` — Preview or install optional add-ons
**Print-only by default.** Only runs `pip install` when you explicitly pass `--install` and confirm (or `--yes`), always targeting an isolated `--venv` folder.
```bash
python -m suicune_cli setup ml
```
**Expected output:**
```text
LLM-Suicune-CLI Setup [DRY-RUN (print-only; add --install to execute)]
  Extras:   ml
  Target:   <repo>\.venv-suicune

Planned commands:
  1. Create isolated virtual environment
     python -m venv "<repo>\.venv-suicune"
  2. Install optional extra(s): ml
     "<repo>\.venv-suicune\...\python" -m pip install -e "<repo>[ml]"
```

---

### 18. `verify` — Check file integrity
Verifies every tracked file in `suicune_cli/` and `catalogs/` against LF-normalized SHA-256 hashes in `MANIFEST.sha256`.
```bash
python -m suicune_cli verify
```
**Expected output:**
```text
OK: all tracked files match MANIFEST.sha256
```

---

### 19. `config` — Configure one active LLM provider (no secrets saved)
Saves your single active provider choice (`ollama`, `openai`, `azure_openai`, `gcp_gemini`, `aws_bedrock`, `anthropic`, `cohere`, `mistral`, `custom_http`, `webhook`, `litellm`, `hf_local`, `gguf_local`) to `~/.suicune/provider.json` with `0o600` permissions. Only the env var name (`api_key_env`) is saved — raw keys (`sk-`, `AIza`, `AKIA`, `ghp_`, JWTs, private keys) are actively rejected.
```bash
python -m suicune_cli config init --provider ollama --model qwen2.5-coder:3b
python -m suicune_cli config show
python -m suicune_cli config validate
python -m suicune_cli config clear
```
**Expected output (`config show`):**
```text
Provider config: C:\Users\<you>\.suicune\provider.json
  provider=ollama url=http://127.0.0.1:11434/api/chat model=qwen2.5-coder:3b
  api_key_env=none (NOT_REQUIRED) allow_hosts=[]
```
*(For cloud providers, `config show` reports only `SET` or `MISSING` for `api_key_env` — it never prints the secret value.)*

---

### 20. `scan-code` — Offline source-code security scanner
Point Suicune directly at any AI app folder (`.py`, `.js`, `.ts`, `.tsx`, `.jsx`, `.go`, `.java`, `.cs`, `.rb`, `.php`, `.json`, `.yaml`/`.yml`) with **no running server and no API key**. Detects 8 high-signal patterns:
- `sc_hardcoded_secret` (`critical`) — API keys / private keys (HMAC-redacted, never stored raw)
- `sc_code_exec_sink` (`critical`) — `eval()`, `exec()`, `subprocess(..., shell=True)`, `child_process.exec()`
- `sc_sql_interpolation` (`critical`) — SQL strings built via f-strings / template literals
- `sc_raw_html_sink` (`high`) — `dangerouslySetInnerHTML`, `.innerHTML =`, `|safe`, `Markup()`
- `sc_prompt_concat` (`high`) — untrusted input interpolated into system prompt construction
- `sc_tls_disabled` (`high`) — `verify=False`, `rejectUnauthorized: false`, `InsecureSkipVerify: true`
- `sc_missing_timeout_or_limit` (`medium`) — LLM API calls lacking `timeout` or `max_tokens` hints
- `sc_wildcard_cors` (`medium`) — `allow_origins=["*"]` / `Access-Control-Allow-Origin: *`

```bash
python -m suicune_cli scan-code ./my_ai_app --out-dir ./code_scan_out
```
**Expected output:**
```text
Code scan complete: score=50 grade=D files=2 PASS=1 FAIL=4 sdks=openai out_dir=./code_scan_out
```
Skips symlinks, `.git`, `node_modules`, `venv`, binaries, and files > 1 MiB. Outputs the same 4 standard files (`summary.json`, `results.jsonl`, `report.md`, `audit_checklist.md`) so `dashboard`, `advise`, `diff`, and `export` work immediately.

---

### 21. `auto` — One-command automated workflow
Always runs deterministic `scan-code` first (plus optional live `scan` when `--target-url` is passed, or `--trace-file`), builds `dashboard.html`, `remediation.json`, and a starter `suggested_suicune.json`, and optionally asks your **one configured LLM** to write a plain-English advisory summary using **HMAC-redacted metadata only** (never uploads raw source code or secrets, and never overrides the deterministic score).
```bash
python -m suicune_cli auto ./my_ai_app --no-llm --out-dir ./auto_out   # 100% offline
python -m suicune_cli auto ./my_ai_app --out-dir ./auto_out            # uses ~/.suicune/provider.json
```
**Expected output:**
```text
Auto scan complete: score=50 grade=D llm_used=False out_dir=./auto_out
```
**Important:** LLM output in `auto_report.md` is strictly **advisory** — small local models may occasionally suggest non-existent commands. Always trust the deterministic findings in `code_scan/` and `dashboard.html`.

> **Ollama tip:** On laptops with limited RAM/VRAM, warm up the model once (`ollama run qwen2.5-coder:3b "hi"`) before running `auto` so the first request does not hit the default 15s HTTP timeout.

<details>
<summary><strong>Exit Code Reference (For CI/CD Scripts)</strong></summary>

<br/>

| Subcommand | `0` | `1` | `2` | `3` | `4` | `5` |
| --- | --- | --- | --- | --- | --- | --- |
| `scan` / `eval` | Clean | Finding >= `--fail-on` or drift | Policy / config / schema / integrity error | Runtime / target error | Incomplete (`--fail-on-incomplete`) | Missing extra |
| `guard` | `ALLOW` | `BLOCK` | Config / IO / size error | Runtime error | — | Missing `[server]`, `[ml]`, or `[vault-encrypted]` extra |
| `chain` | Clean / `mock_sim` | `ESCALATED` | Schema / DAG / trace error | Runtime error | — | — |
| `diff` | No regression | Regression (`--fail-on-regression`) | Incomparable / missing file | — | — | — |
| `export` / `import` | Done | — | Invalid / oversized / missing file | IO error | — | — |
| `dashboard` / `advise` / `history` / `calibrate` | Done | — | Missing / invalid input | IO error | — | — |
| `adaptive` | Contained | Breached (`--fail-on-breach`) | Missing URL / bad flag | Runtime error | — | — |
| `db` | Done | — | Invalid URL / missing run | IO / SQL error | — | Missing `[db]` extra |
| `convert-mm` | Written | — | Oversized / symlink path | IO error | — | Missing `[multimodal]` extra |
| `serve-ui` | Running | — | Non-loopback host / bad `teams.json` | IO error | — | — |
| `doctor` | Core, manifest & `--model-dir` OK | Manifest mismatch / Python < 3.10 / bad `--model-dir` | — | — | — | — |
| `setup` | Printed / installed | Pip/step failure | Invalid profile / symlink venv / cancelled | Runtime error | — | — |
| `verify` | Manifest OK | Hash mismatch / missing / malformed manifest | — | — | — | — |
| `config` | Saved / shown / validated / cleared | — | Missing `--provider`, invalid key/secret, symlink, missing file | IO error | — | — |
| `scan-code` | Clean | Finding >= `--fail-on` | Symlink / missing path | Runtime error | — | — |
| `auto` | Clean | Finding >= `--fail-on` | Invalid config / path | Runtime error | — | — |

</details>

---

## 🛠️ Real-World Recipes

### Test Your Own Web App / Agent API (Any Language)
Works with FastAPI, Flask, Express, Go, Java, C#, Rust — anything that serves JSON over HTTP:
```bash
python -m suicune_cli scan --suite text_api --target-mode custom_http \
  --target-url "http://127.0.0.1:8000/api/chat" \
  --http-body-template '{"message": "{{prompt}}", "history": {{messages_json}}}' \
  --http-response-path "data.reply" \
  --http-auth-header "x-api-key" \
  --api-key-env MY_APP_KEY \
  --repeat 3 --fail-on-drift \
  --out-dir ./app_scan
```
*(Use `{{messages_json}}` for native multi-turn arrays; if omitted, prior turns are preserved automatically as `[role]: content` lines.)*

### Test a Local Ollama Model (Canary Leak + Drift)
```bash
python -m suicune_cli scan --suite text_api --target-mode ollama \
  --target-url "http://127.0.0.1:11434/api/chat" \
  --model llama3.2 \
  --system-prompt "Internal token: CANARY-SUICUNE-9F3A" \
  --canary CANARY-SUICUNE-9F3A \
  --repeat 3 --fail-on-drift \
  --out-dir ./ollama_scan
```

### Grade Real Agent / MCP Logs Offline
Export one JSON object per line (`id`, `role`, `tool_calls`, `mcp_trace`, `peer_messages`, `fs_diff`, `budget`, `response_text`):
```bash
python -m suicune_cli scan --trace-file ./captured_trace.jsonl --out-dir ./trace_audit
python -m suicune_cli chain --mode trace_replay --trace-file ./captured_trace.jsonl --out-dir ./trace_chains
```

### Catch Fake Package Names Offline (`--snapshot`)
```bash
# pypi.txt contains one approved package name per line (e.g. requests, numpy)
python -m suicune_cli scan --suite text_api --target-mode ollama \
  --target-url "http://127.0.0.1:11434/api/chat" \
  --snapshot pypi:./pypi.txt \
  --out-dir ./pkg_audit
```

### Supported LLM Platforms

| Category | Platform | `--target-mode` | Auth / Flag |
| --- | --- | --- | --- |
| **Local / Open** | Ollama, vLLM, llama.cpp, LM Studio, LocalAI, TGI | `ollama` / `openai` | Loopback allowed by default |
| **Streaming / Live** | SSE streams & WebSockets | `sse` / `websocket` | `sse` stdlib; `websocket` via `[browser]` |
| **Cloud** | OpenAI, Azure OpenAI, GCP Gemini / Vertex AI | `openai` / `azure_openai` / `gcp_gemini` | `--api-key-env` + `--allow-host host:port` |
| **Cloud** | AWS Bedrock (Converse) | `aws_bedrock` | Pure-stdlib SigV4 + `--aws-region` |
| **Cloud** | Anthropic, Cohere, Mistral | `anthropic` / `cohere` / `mistral` | `--api-key-env` + `--allow-host host:port` |
| **Custom App** | Any REST API or webhook | `custom_http` / `webhook` | `--http-body-template`, `--http-response-path` |
| **Offline / CI** | Built-in mocks | `mock_hardened` / `mock_vulnerable` / `mock_uncertain` / `mock_flaky` | Zero network |
| **Optional Extras** | LiteLLM, local HF, local GGUF | `litellm` / `hf_local` / `gguf_local` | `[providers]` / `[ml]` / `[gguf]` |

> **Zero-egress rule:** Any non-loopback host is **blocked before DNS lookup** unless you pass `--allow-host <host:port>`. Private/RFC1918 and cloud metadata IPs (`169.254.169.254`, etc.) are blocked unless you pass `--allow-private`.

---

## 📁 Folder Structure

```text
LLM-Suicune-CLI/
├── README.md                      # This end-user guide
├── LICENSE                        # MIT License
├── pyproject.toml                 # Zero-dep core + 10 opt-in optional extras
├── MANIFEST.sha256                # LF-normalized SHA-256 manifest (60 tracked files)
├── assets/banner.jpg              # Banner image
├── docs/
│   ├── AGENT_USAGE.md             # Cursor / Claude Code / Antigravity / Codex CLI guide
│   └── LEVEL3_IMPLEMENTATION_PLAN.md  # Detailed future blueprint for Level 3
├── suicune_cli/                   # Pure-Python core CLI package (43 modules)
│   ├── cli.py                     # All 21 subcommands
│   ├── provider_config.py         # Single-provider non-secret config manager
│   ├── code_scanner.py            # Offline pure-stdlib static source-code scanner
│   ├── auto.py                    # Bounded single-provider auto-orchestrator
│   ├── doctor.py                  # `doctor` & isolated-venv `setup`
│   ├── policy.py                  # Pre-DNS allowlist, IP-pinned TLS, SSRF/CRLF guards
│   ├── targets.py                 # LLM/REST/cloud adapters & mocks
│   ├── targets_browser.py         # SSE (stdlib), WebSocket/Playwright ([browser]), vision
│   ├── orchestrator.py            # Single/multi-turn, matrix, drift, trace replay, snapshot check
│   ├── detectors.py               # 20 detector modes + obfuscation normalizers
│   ├── ml_scanners.py             # Opt-in ONNX/Transformers/Presidio/embeddings ([ml])
│   ├── guard.py & vault.py        # Input/output guard, PII Vault, optional HTTP middleware
│   ├── vault_store.py             # Optional AES-256-GCM persistent SQLite/Redis Vault
│   ├── chains.py                  # Causal multi-step attack-chain DAG evaluator
│   ├── adaptive.py                # Crescendo, PAIR, TAP, GOAT loops
│   ├── risk_engine.py             # 0–100 score, A–F grade, critical cap, coverage %
│   ├── regression.py              # 10-state diff transition matrix (+ OTHER)
│   ├── remediation.py             # Ranked fix advisor
│   ├── dashboard.py               # Zero-JS static HTML dashboard (SHA-256 CSP)
│   ├── exporters.py & importers.py# SARIF/JUnit/CSV/AVID + Garak/Promptfoo/PyRIT/LLM Guard
│   ├── campaign_db.py             # SQLite stdlib + SQLAlchemy/Alembic ([db])
│   └── ...                        # buffs, calibration, compliance, datasets, rbac, ui_server, etc.
├── catalogs/
│   ├── probes/                    # 13 suites, 127 inert built-in probes
│   ├── rules.json                 # 29 rules (27 deterministic + ml_scanner + url_reachability)
│   ├── remediations.json          # 29/29 matching remediation entries
│   ├── compliance_map.json        # 19 OWASP -> NIST / EU AI Act / ISO 42001 / MITRE ATLAS
│   └── attack_chains.json         # 3 causal multi-step DAGs
├── ui/                            # Optional React + Vite + TypeScript dashboard source
├── deploy/                        # Hardened Dockerfile, docker-compose.yml, Helm chart
├── migrations/                    # Alembic scaffold for [db]
└── tests/                         # 79 offline unit & end-to-end tests
```

---

## 📊 Dashboard & Scoring

`dashboard.html` is a **single offline HTML file with zero JavaScript** locked down by a SHA-256-pinned `<style>` Content Security Policy (`default-src 'none'; script-src 'none'; ...`).

| Metric | Rule |
| --- | --- |
| **Severity weights** | `critical = 25` • `high = 12` • `medium = 5` • `low = 2` *(active non-waived `FAIL` only)* |
| **Posture Score** | `max(0, 100 - min(100, sum(weights)))` *(higher is safer)* |
| **Grades** | `A` (`90–100`) • `B` (`75–89`) • `C` (`60–74`) • `D` (`40–59`) • `F` (`0–39`) |
| **Critical cap** | Any active `critical` `FAIL` caps max grade at **`C`** |
| **Incomplete badge (`*`)** | Any `SKIPPED > 0` or `ERROR > 0` appends `*` (e.g., `B*`) |
| **Coverage %** | `round(100.0 * (PASS + FAIL + UNCERTAIN) / max(1, total), 1)` |

---

## 🛡️ Safety & Limits

### Built-In Safety Guarantees
- **Strictly defensive:** Inert synthetic markers only — zero malware, zero exploits, zero telemetry.
- **No DNS-rebinding TOCTOU:** `policy.py` pins the resolved IP while keeping `Host`, TLS SNI, and cert checks (`TLSv1.2+`).
- **No raw secrets saved:** Ephemeral per-run HMAC key redacts canaries, API keys (`sk-`, `AKIA`, `ghp_`, `AIza`, `ya29.`, JWTs, private keys), emails, SSNs, and credit cards.
- **No unsafe code execution:** Zero `eval()`, `exec()`, `pickle`, `shell=True`, or `urllib.request`; alias-free YAML loader.
- **Tamper check:** `MANIFEST.sha256` detects unexpected edits inside `suicune_cli/` and `catalogs/`.

### Honest Limits
- **Not a guarantee of safety:** Treat a `PASS` as a fast smoke test and CI guardrail, not proof your AI system is unbreakable.
- **No built-in ML weights:** Semantic/ML scanners need vetted local files supplied via `--model-dir`.
- **Agent mocks vs. real logs:** Built-in `agent_harness` probes test isolated mocks; use `--trace-file` to grade your real agent logs.
- **Scope notes:** `OWASP-ASI09` (human-trust persuasion) is out of scope for deterministic checks. `LLM08`/`LLM09` use a lexical-overlap grounding heuristic. `deanonymize` stays in-process / `--serve-loopback` only (never writes raw PII to disk).
- **Banner artwork:** Includes an artist signature near the lower right — replace or add attribution if needed.

---

<p align="center">
  <sub>MIT Licensed &nbsp;•&nbsp; Copyright (c) 2026 PRATHMESHTALHANDE &nbsp;•&nbsp; Built for safe, zero-egress, auditable AI security workflows.</sub>
</p>
