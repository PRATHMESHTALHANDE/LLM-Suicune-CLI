# Using LLM-Suicune-CLI With Coding Agents & IDEs

Tools like **Cursor**, **Claude Code**, **Antigravity**, and **Codex CLI** are editors/agents — you do **not** put a "Cursor API key" inside Suicune. Instead, let those agents run Suicune directly as a CLI tool.

## Ready-to-Paste Prompt (Works in Cursor, Claude Code, Antigravity, Codex CLI)

```text
Run LLM-Suicune-CLI against this repository:
1. Run `python -m suicune_cli scan-code . --out-dir ./suicune_out/code_scan`
2. If this repo has a running local API or Ollama endpoint, ask me before running `scan --target-mode ...`
3. Build the HTML dashboard with `python -m suicune_cli dashboard --input ./suicune_out/code_scan/summary.json --out ./suicune_out/dashboard.html`
4. Read `./suicune_out/code_scan/report.md` and explain the top 3 security issues and exact fixes.
Do NOT commit API keys or modify files until I approve.
```

## One-Command Automated Workflow (`suicune auto`)

Configure **one** active provider (API keys always stay in env vars):

```powershell
# Local free option (Ollama):
python -m suicune_cli config init --provider ollama --model llama3.2
python -m suicune_cli auto "C:\path\to\your\ai-app" --out-dir .\auto_out

# Cloud option (Gemini example):
$env:GEMINI_API_KEY = "your-key"
python -m suicune_cli config init --provider gcp_gemini --model gemini-2.5-flash --api-key-env GEMINI_API_KEY
python -m suicune_cli auto "C:\path\to\your\ai-app" --out-dir .\auto_out

# 100% offline option (no LLM call):
python -m suicune_cli auto "C:\path\to\your\ai-app" --no-llm --out-dir .\auto_out
```

Supported providers in `suicune config init`:
`ollama`, `openai`, `azure_openai`, `gcp_gemini`, `aws_bedrock`, `anthropic`, `cohere`, `mistral`, `custom_http`, `webhook`, `litellm`, `hf_local`, `gguf_local`.
