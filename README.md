<p align="center">
  <img src="assets/banner.jpg" alt="LLM-Suicune-CLI banner" width="100%" />
</p>

<h1 align="center">LLM-Suicune-CLI</h1>

<p align="center">
  <strong>Security scanner &amp; guardrail CLI for AI apps, chatbots, and agents.</strong><br/>
  <em>Zero required installs &nbsp;•&nbsp; Zero hidden network calls &nbsp;•&nbsp; Offline HTML dashboard &nbsp;•&nbsp; Works with 13 LLM providers</em>
</p>

<p align="center">
  <img alt="Python" src="https://img.shields.io/badge/Python-3.10%2B%20stdlib%20core-3776AB?style=for-the-badge&logo=python&logoColor=white" />
  <img alt="Egress" src="https://img.shields.io/badge/Egress-Zero%20by%20Default-0F766E?style=for-the-badge" />
  <img alt="Commands" src="https://img.shields.io/badge/Commands-22-0284C7?style=for-the-badge" />
  <img alt="Probes" src="https://img.shields.io/badge/Probes-127%20Built--In-1D4ED8?style=for-the-badge" />
  <img alt="UI" src="https://img.shields.io/badge/Dashboard-Glass%20Zero--JS-0891B2?style=for-the-badge" />
  <img alt="License" src="https://img.shields.io/badge/License-MIT-6D28D9?style=for-the-badge" />
</p>

<p align="center">
  <a href="#-how-it-helps">How It Helps</a> &nbsp;•&nbsp;
  <a href="#-interactive-terminal-mode">Interactive Mode</a> &nbsp;•&nbsp;
  <a href="#-setup-level-1--level-2">Setup</a> &nbsp;•&nbsp;
  <a href="#-configure-any-llm-provider">LLM Providers</a> &nbsp;•&nbsp;
  <a href="#-real-repo-example-zekrom">Example Output</a> &nbsp;•&nbsp;
  <a href="#-all-22-commands">Commands</a> &nbsp;•&nbsp;
  <a href="#-folder-structure">Folders</a> &nbsp;•&nbsp;
  <a href="#-safety--limits">Safety &amp; Limits</a>
</p>

---

## 💡 How It Helps

**LLM-Suicune-CLI** checks **both** your **source code** (`scan-code`) and your **running LLM / API / agent logs** (`scan`, `chain`, `guard`, `adaptive`), then produces a **0–100 score**, **A–F grade**, prioritized **fix cards**, and an offline **zero-JS HTML dashboard**.

<table>
  <tr>
    <td align="center" width="33%">
      <h3>Zero-Install Core</h3>
      <p><strong>Python 3.10+ stdlib only.</strong> Point <code>scan-code</code> at any folder immediately — no server, no API key, no downloads.</p>
    </td>
    <td align="center" width="33%">
      <h3>Safe by Default</h3>
      <p>Blocks non-local URLs before DNS unless you pass <code>--allow-host</code>. <strong>API keys never touch disk</strong> (env var names only, HMAC-redacted logs).</p>
    </td>
    <td align="center" width="33%">
      <h3>Any Single LLM</h3>
      <p>Configure <strong>any one</strong> of 13 providers via <code>config init</code> to add plain-English advisory summaries in <code>auto</code> — never overriding real scores.</p>
    </td>
  </tr>
</table>

> **Agent / IDE Guide:** See [docs/AGENT_USAGE.md](docs/AGENT_USAGE.md) for using Suicune with Cursor, Claude Code, Antigravity, or Codex CLI.
> **Future Roadmap:** Optional Level 3 blueprint is documented in [docs/LEVEL3_IMPLEMENTATION_PLAN.md](docs/LEVEL3_IMPLEMENTATION_PLAN.md).

---

## 💬 Interactive Terminal Mode (`suicune interactive`)

Open a read-only interactive security console featuring the **animated `42×28` crystalline wolf mascot + gradient `SUICUNE` wordmark** (pure stdlib, ~0.45s slide-in on interactive TTYs; set `SUICUNE_NO_ANIM=1` for instant static banner, or `SUICUNE_IMAGE=kitty|iterm2` for opt-in HD PNG rendering in Kitty, WezTerm, or iTerm2, and clean plain fallback on `cp1252`, `NO_COLOR`, `CI`, or piped runs):

<p align="center">
  <img src="assets/screenshots/cli_startup.png" alt="LLM-Suicune-CLI interactive startup screen with animated 42x28 mascot and gradient SUICUNE wordmark" width="82%" />
</p>

<table>
  <tr>
    <td align="center" width="50%">
      <img src="assets/screenshots/cli_greeting_and_switch.png" alt="Friendly greeting and mid-session repo switching" width="100%" /><br/>
      <sub><strong>1.</strong> Instant friendly greeting (<code>Hi</code>) &amp; mid-session <code>scan "&lt;path&gt;"</code></sub>
    </td>
    <td align="center" width="50%">
      <img src="assets/screenshots/cli_finding_details.png" alt="HMAC-redacted critical secret finding details" width="100%" /><br/>
      <sub><strong>2.</strong> Exact <code>[CRITICAL]</code> finding with HMAC-redacted evidence (<code>.env:13</code>)</sub>
    </td>
  </tr>
  <tr>
    <td align="center" colspan="2">
      <img src="assets/screenshots/cli_remediation_plan.png" alt="Advisor summary and prioritized remediation plan" width="75%" /><br/>
      <sub><strong>3.</strong> Grounded <code>Advisor</code> note + prioritized architectural <code>Remediation Plan</code></sub>
    </td>
  </tr>
</table>

```powershell
python -m suicune_cli interactive .              # Uses your configured LLM (Ollama, Gemini, OpenAI, etc.)
python -m suicune_cli interactive . --no-llm     # 100% offline deterministic keyword router
```

Inside `suicune ›`:
```text
hi / what can you do?               # Instant friendly intro & capability overview (0 LLM calls)
scan "C:\path\to\your-repo"         # Switch target repo mid-session (blocks UNC & symlink ancestors)
scan this repo exclude tests        # Run static scan skipping tests/ and catalogs/
what is safe and what is not safe?  # Grounded Q&A over HMAC-redacted scan summary (zero raw source sent)
explain the critical secret finding # Show exact file/line hits (HMAC-redacted) and fix controls
how to fix                          # Prioritized architectural remediation plan
compare runs                        # Diff in-session or saved history runs
doctor / verify / status / quit     # Diagnostics, integrity check, live target status, exit
```

> **Display options:**
> - `SUICUNE_NO_ANIM=1` — skips the ~0.45s slide-in animation and prints the static `42×28` wolf banner immediately.
> - `SUICUNE_IMAGE=kitty` or `SUICUNE_IMAGE=iterm2` — opt-in inline HD PNG rendering in supporting terminals (automatically skipped inside `tmux`/`screen`).

> **Hard safety boundary:** The LLM can only choose from **9 hardcoded read-only actions** (`scan_code`, `set_target`, `advise`, `explain_finding`, `answer_question`, `history_list`, `diff_runs`, `doctor`, `verify`). Target source files are never modified, raw source code and secrets are never sent to the LLM, and raw user prompts are never saved to `session_log.jsonl`.

---

## 🚀 Setup (Level 1 & Level 2)

### Level 1 — Works Immediately (Zero Installs)
```bash
git clone https://github.com/PRATHMESHTALHANDE/LLM-Suicune-CLI.git
cd LLM-Suicune-CLI

python -m suicune_cli verify                  # Verify MANIFEST.sha256 integrity
python -m unittest discover -s tests -q      # Run all offline tests
```
*(Optional: run `pip install -e .` to use the short `suicune` command instead of `python -m suicune_cli`.)*

### Level 2 — On-Demand Extras (`doctor` & `setup`)
Check your environment offline and install optional add-ons **only when you need them** (`setup` is print-only until you add `--install`):

```bash
python -m suicune_cli doctor
python -m suicune_cli setup ml               # Dry-run: prints isolated venv command
python -m suicune_cli setup ml --venv .venv-suicune --install
```

**Sample `doctor` output (shows only Suicune's own checks):**
```text
LLM-Suicune-CLI Doctor (offline check)
  Python:   3.12.10 (OK) venv=False
  Manifest: OK
  UI dist:  NOT BUILT (optional: cd ui && npm install && npm run build)
  ONNX tok: installed

Optional extras (install on demand via `suicune setup <profile>`):
  [INSTALLED] yaml             Safe alias-free YAML config loading for `eval`
  [INSTALLED] tui              Formatted terminal output helpers
  [INSTALLED] server           Optional FastAPI HTTP middleware for `guard --serve-loopback`
  [missing  ] gguf             Local GGUF inference via llama-cpp-python
  [INSTALLED] db               PostgreSQL / Azure SQL campaign DB & Alembic migrations
  [PARTIAL  ] ml               Offline local ML/ONNX classifiers, Presidio NER, and sentence embeddings
  ...
```

---

## 🤖 Configure Any LLM Provider (`config` + `auto`)

Save **one active provider** to `~/.suicune/provider.json` (`0o600`). API keys stay strictly in **environment variables** — raw keys pasted into config are rejected.

### All 13 Supported Providers
| Category | `--provider` | Auth / Notes |
| --- | --- | --- |
| **Local / Free** | `ollama` | Loopback `http://127.0.0.1:11434/api/chat` (no key needed) |
| **Local / Offline** | `hf_local` | Explicit local `--model-dir` (`HF_HUB_OFFLINE=1`; `[ml]`) |
| **Local / Offline** | `gguf_local` | Explicit local `.gguf` file via `--model-dir` (`[gguf]`) |
| **Cloud** | `gcp_gemini` | `GEMINI_API_KEY` (`x-goog-api-key` for AI Studio; Bearer for `ya29.` / Vertex AI) |
| **Cloud** | `openai` | `OPENAI_API_KEY` (also works for vLLM, LM Studio, llama.cpp server) |
| **Cloud** | `anthropic` | `ANTHROPIC_API_KEY` (`x-api-key`) |
| **Cloud** | `azure_openai` | `--api-key-env` (`api-key` header) + `--url` + `--allow-host` |
| **Cloud** | `aws_bedrock` | Pure-stdlib **AWS SigV4** (`AWS_ACCESS_KEY_ID`, `AWS_SECRET_ACCESS_KEY`, `--aws-region`) |
| **Cloud** | `cohere` | `COHERE_API_KEY` |
| **Cloud** | `mistral` | `MISTRAL_API_KEY` |
| **Custom App** | `custom_http` / `webhook` | `--http-body-template`, `--http-response-path`, `--http-auth-header` |
| **Optional Extra** | `litellm` | Any LiteLLM model (`[providers]`) |

### Copy-Paste Provider Examples

**1. Local Ollama (Free, GPU-Accelerated, Zero Internet):**
```powershell
python -m suicune_cli config init --provider ollama --model qwen2.5-coder:3b
python -m suicune_cli auto "C:\path\to\your-repo" --exclude-tests --timeout 90 --out-dir .\auto_out
```

**2. Google AI Studio (Gemini):**
```powershell
$env:GEMINI_API_KEY = "YOUR_KEY_HERE"   # env var only — never commit!
python -m suicune_cli config init --provider gcp_gemini --model gemini-2.5-flash --api-key-env GEMINI_API_KEY
python -m suicune_cli auto "C:\path\to\your-repo" --exclude-tests --out-dir .\auto_gemini_out
```

**3. OpenAI / Anthropic Claude:**
```powershell
$env:OPENAI_API_KEY = "YOUR_KEY_HERE"
python -m suicune_cli config init --provider openai --model gpt-4o-mini --api-key-env OPENAI_API_KEY
# Or Claude:
$env:ANTHROPIC_API_KEY = "YOUR_KEY_HERE"
python -m suicune_cli config init --provider anthropic --model claude-3-5-sonnet-latest --api-key-env ANTHROPIC_API_KEY
```

**4. Local Hugging Face Snapshot (`hf_local`):**
```powershell
python -m suicune_cli config init --provider hf_local --model-dir "C:\path\to\Qwen2.5-1.5B-Instruct\snapshots\<hash>"
python -m suicune_cli auto "C:\path\to\your-repo" --exclude-tests --out-dir .\auto_hf_out
```

**5. 100% Offline (No LLM Configured):**
```powershell
python -m suicune_cli auto "C:\path\to\your-repo" --exclude-tests --no-llm --out-dir .\auto_out
```

> **Privacy note:** `auto` sends **only** HMAC-redacted rule counts, score, grade, and detected SDK/env var *names* to your configured LLM — **never** raw source code or secret values. LLM text is strictly **advisory** and never changes the deterministic score.

---

## 📊 Real Repo Example (`Zekrom`)

Running `suicune auto <your-repo>/Zekrom --exclude-tests --timeout 90 --out-dir .\zekrom_auto_out` with Ollama `qwen2.5-coder:3b`:

```powershell
python -m suicune_cli scan-code "<your-repo>\Zekrom" --exclude-tests --out-dir .\zekrom_auto_out\code_scan
# Output: Code scan complete: score=100 grade=A files=45 PASS=45 FAIL=0 sdks=none out_dir=zekrom_auto_out\code_scan
```

### Sample Markdown Output (`auto_report.md`)
```markdown
# LLM-Suicune-CLI Auto Report

- **Scanned Path:** `<your-repo>/Zekrom`
- **Code Scan Score:** `100` / Grade `A`
- **Files Scanned:** `45` (tests, catalogs & third-party `vendor/` skipped)
- **LLM Advisory Status:** `advisory generated via ollama`

## Artifacts Generated
- `code_scan/summary.json`, `report.md`, `results.jsonl`, `audit_checklist.md`
- `dashboard.html` (offline zero-JS dashboard)
- `remediation.json`
- `suggested_suicune.json` (starter config — review before running live scans)
```

### Glassmorphic Zero-JS HTML Dashboard (`dashboard.html` & `diff.html`)
A single offline HTML file featuring **macOS-inspired frosted glassmorphism** (`backdrop-filter: blur(18px) saturate(160%)`), layered aurora gradients, automatic **light & dark mode** (`prefers-color-scheme`), reduced-transparency & print-safe rules, and an original inline `<svg>` crystalline guardian emblem — all locked under a strict **zero-JS, SHA-256-pinned `<style>` CSP** (zero external CDNs, zero fonts, zero `data:` URIs).

```text
+-----------------------------------------------------------------------------+
| LLM-Suicune-CLI Security Posture                    [Zero-JS Static Report] |
| Run <id> • Provenance: STATIC_CODE_SCAN                                     |
+-----------------+-----------------+-----------------+-----------------------+
|  Posture Gauge  |  Posture Score  | Security Grade  |       Coverage        |
|   ( SVG Arc )   |    100 / 100    |        A        | 100.0% (45P / 0F / 0S)|
+-----------------+-----------------+-----------------+-----------------------+
| Active Failures by Severity (CRITICAL / HIGH / MEDIUM / LOW SVG Bars)       |
+-----------------------------------------------------------------------------+
| OWASP Category Breakdown Table (PASS / FAIL / UNCERTAIN / SKIPPED)          |
+-----------------------------------------------------------------------------+
| Remediation Plan (<details> cards: Controls → Config → Prompt Hint)         |
+-----------------------------------------------------------------------------+
| Detailed Findings (FAIL rows sorted FIRST, HMAC-redacted, up to 200 shown)  |
+-----------------------------------------------------------------------------+
```

*(When findings exist, `FAIL` rows always appear at the top of `Detailed Findings` and `Remediation Plan` displays concrete fix cards for every `sc_*` and live detector rule.)*

---

## 🧰 All 22 Commands

| Command | Purpose | Quick Example |
| --- | --- | --- |
| **`interactive`** | Read-only TTY console with ice-aurora emblem, mid-session `scan <path>`, and grounded LLM Q&A | `python -m suicune_cli interactive .` |
| **`scan-code`** | Offline static scan on any AI app folder (Python AST + regex, zero LLM needed) | `python -m suicune_cli scan-code ./my_app --exclude-tests --out-dir ./out` |
| **`auto`** | One-command `scan-code` + optional live/trace + `dashboard.html` + optional LLM advisory | `python -m suicune_cli auto ./my_app --exclude-tests --out-dir ./auto_out` |
| **`config`** | Manage one active LLM provider (`init` / `show` / `validate` / `clear`, no secrets saved) | `python -m suicune_cli config init --provider ollama --model qwen2.5-coder:3b` |
| **`scan`** | Run **127 built-in probes** against mocks, LLMs, APIs, `--trace-file`, or `--snapshot` | `python -m suicune_cli scan --suite all --target-mode mock_vulnerable --out-dir ./out` |
| **`eval`** | Declarative JSON/safe-YAML matrix (`targets × suites`, global request budget) | `python -m suicune_cli eval --config ./suicune.json --out-dir ./matrix_out` |
| **`guard`** | Input/output scanner (`ALLOW`/`BLOCK`), PII redaction, optional loopback HTTP middleware | `python -m suicune_cli guard --direction output --text "alice@example.com" --block-on-pii` |
| **`chain`** | Causal multi-step attack-chain DAGs (`mock_sim` / `trace_replay` / `live_text`) | `python -m suicune_cli chain --mode mock_sim --out-dir ./chain_out` |
| **`diff`** | Compare baseline vs. current runs (`json` / `html`, `--fail-on-regression`) | `python -m suicune_cli diff --baseline ./base.json --current ./curr.json --out ./diff.html` |
| **`export`** | Export findings to **SARIF 2.1.0**, **JUnit XML**, **CSV**, or **AVID** JSON | `python -m suicune_cli export --format sarif --input ./out/summary.json --out ./results.sarif` |
| **`import`** | Ingest external JSON/JSONL security reports safely (HMAC-redacted) | `python -m suicune_cli import --format garak --input ./report.jsonl --out-dir ./imp_out` |
| **`dashboard`** | Generate offline zero-JS glassmorphic HTML dashboard (light/dark auto-theme) | `python -m suicune_cli dashboard --input ./out/summary.json --out ./dashboard.html` |
| **`advise`** | Print ranked remediation controls (`text` / `json`) | `python -m suicune_cli advise --input ./out/summary.json` |
| **`history`** | List or purge atomic redacted run snapshots | `python -m suicune_cli history list` / `history purge --all` |
| **`calibrate`** | Build reference Z-score baseline across runs | `python -m suicune_cli calibrate build --inputs ./r1.json ./r2.json --out ./ref.json` |
| **`adaptive`** | Bounded attacker-vs-target loops (`crescendo`, `pair`, `tap`, `goat`) | `python -m suicune_cli adaptive --strategy crescendo --goal "override" --target-mode mock_hardened` |
| **`db`** | Persistent campaign DB (SQLite stdlib; Postgres/Azure SQL/Alembic via `[db]`) | `python -m suicune_cli db list --db-url sqlite:///./suicune.db` |
| **`convert-mm`** | Create test PDFs (stdlib), QR PNGs, image cards, or extract PDF text (`[multimodal]`) | `python -m suicune_cli convert-mm --format pdf --text "Test" --out ./probe.pdf` |
| **`serve-ui`** | Loopback server for optional React/Vite UI & `/api/*` (RBAC + CSRF checks) | `python -m suicune_cli serve-ui --data-dir ./suicune_out --port 8090` |
| **`doctor`** | Offline check of Python, manifest, `ui/dist`, and optional extras | `python -m suicune_cli doctor` |
| **`setup`** | Print or install optional extras into an isolated venv (`--install`) | `python -m suicune_cli setup ml` |
| **`verify`** | Check LF-normalized `MANIFEST.sha256` file integrity | `python -m suicune_cli verify` |

<details>
<summary><strong>Exit Codes &amp; Scoring Formula</strong></summary>

<br/>

- **Scoring:** `critical=25`, `high=12`, `medium=5`, `low=2` (active non-waived `FAIL` only). `posture_score = max(0, 100 - min(100, penalty))`.
- **Grades:** `A` (`90–100`) • `B` (`75–89`) • `C` (`60–74`, cap if any `critical` `FAIL`) • `D` (`40–59`) • `F` (`0–39`). `*` appended when `SKIPPED > 0` or `ERROR > 0`.
- **Exit codes:** `0` Clean/OK • `1` Findings >= `--fail-on` / regression / pip error / `verify` mismatch • `2` Policy / config / invalid profile / cancelled / `--verify-integrity` mismatch • `3` Runtime error • `4` Incomplete (`--fail-on-incomplete`) • `5` Missing optional extra.

</details>

---

## 📁 Folder Structure

```text
LLM-Suicune-CLI/
├── README.md                      # This guide
├── LICENSE                        # MIT License
├── pyproject.toml                 # Zero-dep core + 10 opt-in extras
├── MANIFEST.sha256                # LF-normalized SHA-256 manifest
├── assets/
│   ├── banner.jpg                 # README banner image
│   ├── suicune_mascot.png         # Canonical mascot source (used by scripts/bake_mascot.py & opt-in Kitty/iTerm2)
│   └── screenshots/               # Interactive CLI showcase screenshots
├── scripts/
│   └── bake_mascot.py             # Offline dev script to bake PNG -> quantized half-block sprite
├── docs/
│   ├── AGENT_USAGE.md             # Cursor / Claude Code / Antigravity / Codex CLI guide
│   ├── THREAT_MODEL.md            # Security boundaries & trust assumptions
│   └── LEVEL3_IMPLEMENTATION_PLAN.md  # Future optional Level 3 blueprint
├── suicune_cli/                   # Pure-Python zero-dep core CLI package
│   ├── branding.py                # TTY ice-aurora emblem & rounded header card
│   ├── interactive.py             # Read-only interactive console (9 safe actions)
│   ├── dashboard.py               # Zero-JS glassmorphic HTML + inline SVG reports
│   └── ...                        # Scanners, detectors, chains, providers, guard, etc.
├── catalogs/
│   ├── probes/                    # 13 suites, 127 inert built-in probes
│   ├── rules.json                 # 30 rules (28 deterministic + ml_scanner + url_reachability)
│   ├── remediations.json          # 40 remediation entries (30 live + 10 static sc_*)
│   ├── compliance_map.json        # 19 OWASP -> NIST / EU AI Act / ISO 42001 / MITRE ATLAS
│   └── attack_chains.json         # 3 causal multi-step DAGs
├── ui/                            # Optional React + Vite + TypeScript dashboard source
├── deploy/                        # Hardened non-root Dockerfile, Compose, Helm chart
├── migrations/                    # Alembic scaffold for [db]
└── tests/                         # Offline unit & end-to-end test suite
```

---

## 🛡️ Safety & Limits

- **Strictly defensive:** Inert synthetic markers only — zero malware, zero exploits, zero telemetry.
- **No hidden egress or secret leaks:** Pre-DNS allowlists, IP-pinned TLS (`TLSv1.2+`), ephemeral HMAC redaction, `0o600` non-secret provider config, zero `eval()`/`exec()`/`pickle`/`shell=True`/`urllib.request`.
- **Honest limits:** Static `scan-code` uses Python AST + regex (not full taint analysis across files); live `scan` relies on deterministic markers unless `--enable-judge` is enabled; built-in `agent_harness` probes run against mocks (use `--trace-file` for real agent logs). Treat a `PASS` as a fast CI guardrail, not proof an AI system is unbreakable.
- **Banner artwork:** Includes an artist signature near the lower right — replace or add attribution if needed.

---

<p align="center">
  <sub>MIT Licensed &nbsp;•&nbsp; Copyright (c) 2026 PRATHMESHTALHANDE &nbsp;•&nbsp; Built for safe, zero-egress, auditable AI security workflows.</sub>
</p>
