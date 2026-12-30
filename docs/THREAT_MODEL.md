# Threat Model — `LLM-Suicune-CLI`

> **Status:** Draft created during defensive source audit using [`cloudflare/security-audit-skill`](https://github.com/cloudflare/security-audit-skill).

## Scope & Principals
- **Operators / Developers:** Local users running `suicune` CLI, `guard`, `auto`, `scan-code`, or `serve-ui`.
- **Untrusted Inputs:**
  - Model/agent outputs evaluated by `detectors.py` and `guard.py`.
  - Source repositories scanned by `scan-code` / `auto`.
  - External report imports (`garak`, `promptfoo`, `pyrit`, `llm-guard`) and local benchmark datasets (`harmbench`, `advbench`, `xstest`).
  - Remote HTTP, SSE, WebSocket, and Playwright targets specified via `--target-url`.
  - HTTP clients calling `guard` (`--allow-non-loopback`) or `serve-ui`.

## Trust Boundaries & Controls
1. **Advisory LLM Credentials vs. Live Scan Targets (`suicune auto`)**
   - *Invariant:* Credentials from `~/.suicune/provider.json` (used for metadata-only advisory summaries) must **never** be forwarded to `--target-url`.
   - *Control:* `auto.py` requires explicit `--target-api-key-env`, `--target-allow-host`, and `--target-mode` (defaulting to `custom_http`).
2. **Outbound Egress & SSRF / DNS Rebinding (`policy.py`, `targets_browser.py`)**
   - *Invariant:* Non-loopback egress requires explicit `--allow-host`; DNS resolution must be pinned to the validated IP; redirects and private/metadata IPs (`169.254.169.254`, RFC1918) are blocked unless explicitly opted in.
   - *Control:* IP-pinned `http.client` connections with TLS 1.2+ floor; IP-pinned sockets for WebSockets; `page.route("**/*", ...)` origin/IP filtering in Playwright.
3. **Local Guard & Self-Hosted UI Services (`guard.py`, `ui_server.py`)**
   - *Invariant:* Services bind to literal loopback by default. Non-loopback `guard` deployments require explicit `SUICUNE_GUARD_BEARER_TOKEN` and `--allowed-host` (unless `allow_any_host=True`).
   - *Control:* Strict `Content-Security-Policy` headers, `X-Content-Type-Options: nosniff`, `Host`/`Origin` port-normalized verification, symlink rejection on static asset serving.
4. **Filesystem & Untrusted Input Parsing (`importers.py`, `datasets.py`, `config.py`, `cli.py`, `orchestrator.py`)**
   - *Invariant:* Symlinks are rejected explicitly on **all** platforms including Windows (`path.is_symlink()`, since `os.O_NOFOLLOW` is unavailable on Windows); file sizes and JSON nesting depths are bounded.
5. **Detector & Normalizer Parity (`converters.py`, `detectors.py`)**
   - *Invariant:* `expand_normalized_variants()` uses the same 256 KiB bound as `MAX_GUARD_BYTES`; refusal-context downgrades are scoped to a ±80-character window around the matched marker; `vbscript:` and `blob:` URIs are rejected offline.
6. **Offline Local ML (`providers_ext.py`)**
   - *Invariant:* When `offline=True`, `HF_HUB_OFFLINE=1` and `TRANSFORMERS_OFFLINE=1` are enforced unconditionally and `trust_remote_code=False` is passed to Hugging Face pipelines.

## Known Limitations
- `MANIFEST.sha256` detects accidental/unexpected edits locally; it is not cryptographically signed against an attacker with write access to the checkout directory.
- `sc_*` static checks in `code_scanner.py` are heuristic pattern/AST checks and do not replace full dataflow/taint analysis.
