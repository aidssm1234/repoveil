<div align="center">

# Repoveil

**Visual Codebase Map & Reversible Secret-Safe AI Context Packer — 100% Offline, Zero Dependencies.**

[![License: MIT](https://img.shields.io/badge/License-MIT-emerald.svg)](LICENSE)
[![Dependencies: 0](https://img.shields.io/badge/Dependencies-0-blue.svg)](#quick-start)
[![Python 3.9+](https://img.shields.io/badge/Python-3.9%2B-3776AB.svg)](#cli--mcp-mode)
[![Live Demo](https://img.shields.io/badge/Live_Demo-GitHub_Pages-0ea5e9.svg)](https://aidssm1234.github.io/repoveil/)

[**Try Live Interactive Demo (0 Install · Disconnect Wi-Fi to Verify)**](https://aidssm1234.github.io/repoveil/)

</div>

---

## Why Repoveil?

Feeding an entire private repository to Claude, ChatGPT, or Gemini wastes tokens and risks leaking API keys, database URIs, private IPs, PEM private keys, and internal project names. Replacing everything with `[REDACTED]` breaks code structure and makes AI replies painful to paste back.

**Repoveil** solves both problems in a single offline workflow:
1. **Slice only what matters**: Visualize your repository's file dependencies and token sizes, click a module, and grab its connected dependencies — cutting context size before you paste.
2. **Veil → Ask AI → Restore**: Deterministically replace secrets with consistent placeholders (`__DB_URI_1__`, `__API_KEY_1__`, `__PRIVATE_KEY_1__`, `__SECRET_VAL_1__`, `__CUSTOM_1__`) so the LLM still understands data flow, then **losslessly restore** the AI's reply back to original local values in one click.

| Tool | Visual Dep Selection | Deterministic Reversible Redaction | 100% Offline / 0 Deps | Built-in `stdio` MCP |
| :--- | :---: | :---: | :---: | :---: |
| **Repoveil** | Yes | **Yes (Redact &harr; Restore)** | **Yes (Single HTML / Stdlib Py)** | **Yes (`--mcp`)** |
| Repomix / Gitingest | No | No (warn/skip only) | Partial | Yes |
| GitNexus / GitDiagram | Yes | No | Partial | Yes |
| Gitleaks | No | No (one-way scan) | Yes | No |

---

## Quick Start

### Option 1: Browser (Zero Install — Works Offline)
Open the [**Live Demo**](https://aidssm1234.github.io/repoveil/) or download [`index.html`](index.html) and double-click it offline:
- Test immediately with 3 built-in sample repos (`FinTech API`, `SaaS Auth`, `Go Billing`) or click **Open Local Folder** (100% client-side, 0 network requests).
- Switch to **Quick Text / Log Veil** to redact & restore `.env` files, stack traces, SQL, or emails in 3 seconds.

### Option 2: Single-File Python CLI (Python 3.9+ Stdlib Only)

```bash
# 1. Pack current repo with reversible secret redaction & save local mapping
python3 repoveil.py . --custom "AcmePay,ProjectTitan" --save-map .veilmap.json > safe_context.txt

# 2. Generate CODEMAP.md + Mermaid dependency diagram
python3 repoveil.py . --codemap > CODEMAP.md

# 3. Restore AI response back to original local values
python3 repoveil.py --restore ai_reply.txt --map .veilmap.json > restored.py
```

### Option 3: One-Line MCP Setup for Claude Code / Cursor

```bash
# Auto-register Repoveil as a zero-dependency stdio MCP server
python3 repoveil.py . --install-mcp claude   # or: cursor | all
```

Exposes 3 local MCP tools: `get_codebase_map`, `read_redacted_files`, and `restore_text`.

---

## What Repoveil Detects (Pure Rules + Entropy, No ML Models)
- **PEM Private Keys** (`-----BEGIN ... PRIVATE KEY-----`)
- **Database URIs** (`postgres://`, `mysql://`, `mongodb+srv://`, `redis://`, `amqp://`)
- **API Keys & Tokens** (OpenAI `sk-...`, GitHub `ghp_...`, AWS `AKIA...`, Google `AIza...`, `Bearer ...`, JWTs)
- **Sensitive `.env` / Config Assignments** (`*_SECRET`, `*_TOKEN`, `*_PASSWORD`, `*_API_KEY`, `*_CREDENTIAL`)
- **High-Entropy Random Strings** (Shannon entropy detection for unnamed secrets)
- **Internal IPs, Emails & Custom Company/Project Terms**

---

## Non-Goals (Keeping It Fast & Maintainable)
To remain a tiny, auditable, zero-maintenance tool:
- **No cloud backend, accounts, telemetry, or network calls** — ever.
- **No heavy local NLP/LLM models** — deterministic rules + entropy start in milliseconds.
- **No Electron or external runtime dependencies** — pure HTML/JS and Python 3.9+ stdlib only.

---

## Running Tests

```bash
python3 test_repoveil.py
```

## License

[MIT](LICENSE)
