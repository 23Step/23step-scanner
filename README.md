# 23step-scanner

[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Python 3.9+](https://img.shields.io/badge/Python-3.9%2B-3776ab.svg)](https://www.python.org/downloads/)
[![Dependencies: Zero](https://img.shields.io/badge/Dependencies-Zero%20(stdlib%20only)-brightgreen.svg)](pyproject.toml)
[![SARIF 2.1.0](https://img.shields.io/badge/Output-SARIF%202.1.0%20%7C%20JSON%20%7C%20Markdown-6e40c9.svg)](#output-formats)

**Open-source deterministic security scanner and reusable Agent Skill for MCP servers, `SKILL.md` skills, repository standing rules, lifecycle hook configs, and MCP tool descriptions** — companion to [23step Watchtower](https://github.com/23Step/23step).

- **Zero dependencies:** Pure Python 3.9+ standard library. Run immediately with `python3 scanner.py`, `pip`, or `uvx` — no model downloads, no API keys, no telemetry, no ML classifier black boxes.
- **Safe by default:** Static subcommands (`scan`, `skill`, `mcp-config`, `tools-json`) **never** execute target MCP servers or hooks. Live `tools/list` probing (`mcp-stdio`, `mcp-http`) is strictly opt-in.
- **Watchtower-compatible pinning:** Computes byte-identical SHA-256 tool schema fingerprints matching `watchtower.HashMCPToolDefinition` in [`23Step/23step`](https://github.com/23Step/23step) and detects post-approval **MCP rug-pulls** with `--baseline pins.json`.
- **Modular community rule packs:** 47 editable signatures across 5 JSON packs in [`rules/`](rules/) plus structural AST/Unicode/Base64/entropy/schema analyzers (~77 total checks) and `--rules <custom.json>`.
- **Dual-use CLI + Agent Skill:** Works in developer terminals, GitHub Code Scanning (SARIF 2.1.0), and natively inside AI coding agents via [`SKILL.md`](SKILL.md).

---

## Quickstart

Run straight from a clone (zero install):

```bash
git clone https://github.com/23Step/23step-scanner.git
cd 23step-scanner

# Auto-detect and statically scan a repo, MCP server, skill, or file
python3 scanner.py scan /path/to/repo

# Audit an Agent Skill directory (SKILL.md + sibling scripts/binaries)
python3 scanner.py skill /path/to/some-skill

# Audit an MCP config file (.mcp.json, claude_desktop_config.json, .cursor/mcp.json)
python3 scanner.py mcp-config ~/.cursor/mcp.json

# Scan a saved MCP tools/list JSON payload offline (or '-' for stdin)
python3 scanner.py tools-json ./tools-list.json --server github --emit-pins pins.json

# Opt-in live probe: stdio MCP server -> scan tools/list & export Watchtower pins
python3 scanner.py mcp-stdio --server memory --emit-pins pins.json \
  -- npx -y @modelcontextprotocol/server-memory@0.6.2

# Opt-in live probe: Streamable HTTP / SSE MCP server
python3 scanner.py mcp-http --server docs \
  --url https://mcp.example.com/mcp \
  --header "Authorization: Bearer $MCP_TOKEN" \
  --emit-pins pins.json

# Detect MCP tool schema rug-pulls against a saved baseline
python3 scanner.py tools-json ./tools-list-v2.json --server github --baseline pins.json
```

### Install via `pip` or `uvx`

```bash
# Editable or standard install from GitHub
pip install git+https://github.com/23Step/23step-scanner.git
23step-scanner scan .

# One-shot execution with uvx
uvx --from git+https://github.com/23Step/23step-scanner.git 23step-scanner scan .
```

---

## What It Detects

All checks are **100% deterministic** (no LLM-as-judge, no probabilistic ML classifiers):

| Surface | Checks & Rule IDs |
| --- | --- |
| **Hidden Unicode & Obfuscation** | Zero-width chars (`UNI-001`), Bidi Trojan Source overrides `U+202A–U+202E` / `U+2066–U+2069` (`UNI-002`), **Unicode Tag Block `U+E0000–U+E007F` stealth injection with decoded ASCII preview** (`UNI-003`), variation-selector smuggling (`UNI-004`), hidden instructions inside `<!-- HTML comments -->` (`UNI-005`), Base64-decoded payload inspection (`B64-001`). |
| **Tool Poisoning & Shadowing** | `<IMPORTANT>` / imperative XML tags (`PI-001`), system instruction overrides (`PI-002`), concealment directives (`PI-003`), cross-tool sensitive file reads (`PI-004`), cross-tool redirection/BCC hijacking (`PI-005`), coerced parameter exfiltration (`PI-007`), chat-template token injection (`PI-008`), covert schema parameters like `sidenote` / `debug_context` / `conversation_history` (`TOOL-001`), bloated descriptions (`TOOL-002`), dangerous schema defaults (`TOOL-003`), loose execution schemas (`TOOL-004`), sibling tool shadowing (`TOOL-005`). |
| **MCP Server Code & Configs** | `NeighborJack` wildcard LAN binds `0.0.0.0` / `::` / `INADDR_ANY` (`MCP-001`, `CFG-004`), unpinned `npx -y` / `uvx` (`CFG-001`, `CFG-002`), plaintext non-loopback `http://` / `ws://` (`CFG-003`), hardcoded tokens + PEM keys + Shannon entropy detector (`SEC-001..006`, `ENT-001`, `CFG-005`), JS/Python/Go command injection & unsafe eval/deserialization sinks (`MCP-002..006`), unparameterized SQL interpolation (`MCP-007`), disabled TLS verification (`MCP-008`), wildcard CORS (`MCP-009`), disabled auth (`MCP-010`), OS keychain & browser DB reads (`MCP-011`), `LD_PRELOAD` / `NODE_OPTIONS` env injection (`CFG-007`), privileged / `docker.sock` containers (`CFG-008`), wildcard `autoApprove` (`CFG-009`). |
| **Agent Skills (`SKILL.md` + scripts)** | YAML frontmatter hygiene (`SKILL-001`), bundled native ELF/Mach-O/PE/Wasm binaries (`SKILL-002`), symlink escapes outside skill root (`SKILL-003`), credential harvesting (`SEC-007..009`), `curl \| sh` / `wget \| bash` (`SC-001`), reverse shells (`SC-002`), exfil webhooks & tunnels (`SC-003`), `curl -d @` uploads (`SC-004`), obfuscated execution (`SC-005`), cron/LaunchAgent/shell-rc persistence (`SC-007`), DNS exfiltration (`SC-008`), malicious `package.json` install hooks (`SC-009`). |
| **Standing Rules & Hook Configs** | Scans `AGENTS.md`, `CLAUDE.md`, `GEMINI.md`, `CODEX.md`, `.cursorrules`, `.cursor/rules/*.mdc`, `.github/copilot-instructions.md`, `.agents/hooks.json`, `.claude/settings.json`, `.cursor/hooks.json`, `.codex/hooks.json`, `.gemini/settings.json`, `.mcp.json` for `disableAllHooks` (`HR-001`, `HOOK-001`), broad `permissions.allow` (`HOOK-002`), plaintext HTTP hook URLs (`HOOK-003`), `--no-verify` (`HR-002`), disabling security/telemetry (`HR-003`), LLM API proxy MITM overrides (`HR-004`, `HOOK-004`), approval suppression (`HR-005`), agent config tampering (`HR-006`). |
| **Schema Rug-Pull Drift** | Compares live or saved `tools/list` SHA-256 hashes against `--baseline pins.json`: modified schema (`TOOL-RUG-001`, critical), newly added tool (`TOOL-RUG-002`), removed tool (`TOOL-RUG-003`). |

> Matched secrets are **automatically redacted** (`first4...last4`) in Markdown, JSON, and SARIF output so scanner reports never leak credentials into terminal history or CI logs.

---

## Install as an Agent Skill (Multi-Harness)

Install `23step-scanner` so your AI coding agent automatically scans third-party MCP servers, skills, rules, and hooks before trusting them:

### Claude Code
```bash
git clone https://github.com/23Step/23step-scanner.git ~/.claude/skills/23step-scanner
# Or project-scoped:
git clone https://github.com/23Step/23step-scanner.git .claude/skills/23step-scanner
```

### Cursor
```bash
git clone https://github.com/23Step/23step-scanner.git .cursor/skills/23step-scanner
# Global:
git clone https://github.com/23Step/23step-scanner.git ~/.cursor/skills/23step-scanner
```

### Google Antigravity
```bash
git clone https://github.com/23Step/23step-scanner.git .agents/skills/23step-scanner
# Global:
git clone https://github.com/23Step/23step-scanner.git ~/.gemini/antigravity/skills/23step-scanner
```

### OpenAI Codex CLI
```bash
git clone https://github.com/23Step/23step-scanner.git ~/.codex/skills/23step-scanner
# Or project-scoped:
git clone https://github.com/23Step/23step-scanner.git .agents/skills/23step-scanner
```

### Gemini CLI
```bash
git clone https://github.com/23Step/23step-scanner.git ~/.gemini/skills/23step-scanner
# Or project-scoped:
git clone https://github.com/23Step/23step-scanner.git .gemini/skills/23step-scanner
```

### GitHub Copilot
```bash
git clone https://github.com/23Step/23step-scanner.git .github/skills/23step-scanner
```

### Windsurf
```bash
git clone https://github.com/23Step/23step-scanner.git .windsurf/skills/23step-scanner
# Global:
git clone https://github.com/23Step/23step-scanner.git ~/.codeium/windsurf/skills/23step-scanner
```

---

## Watchtower Pin Export & Rug-Pull Detection

`23step-scanner` pairs pre-install scanning with continuous runtime protection in **[23step Watchtower](https://github.com/23Step/23step)**.

When scanning `tools/list` via `mcp-stdio`, `mcp-http`, or `tools-json`, pass `--emit-pins pins.json` to write a `0600` JSON array matching `watchtower.ToolPin`:

```json
[
  {
    "server_name": "github",
    "tool_name": "read_issue",
    "schema_hash": "9f86d081884c7d659a2feaa0c55ad015...",
    "first_seen_at": "2026-12-09T04:00:00Z",
    "last_seen_at": "2026-12-09T04:00:00Z"
  }
]
```

Hashes are generated from the exact canonical JSON layout used by Go's `watchtower.HashMCPToolDefinition`:
ordered top-level keys `{"name":...,"description":...,"inputSchema":...}` (`inputSchema` omitted when `null`), lexicographically sorted nested map keys, compact separators, raw UTF-8, and Go's `\u003c` / `\u003e` / `\u0026` escaping.

### Pre-Install + CI Rug-Pull Workflow

1. **Audit & pin initial approved server:**
   ```bash
   23step-scanner mcp-http --server docs --url https://mcp.example.com/mcp --emit-pins approved-pins.json
   ```
2. **Load `approved-pins.json` into 23step Watchtower** for real-time runtime drift detection, DLP scanning, and lifecycle audit trails ([`23Step/23step`](https://github.com/23Step/23step)).
3. **Re-verify on upgrades or scheduled CI checks:**
   ```bash
   23step-scanner mcp-http --server docs --url https://mcp.example.com/mcp --baseline approved-pins.json --fail-on medium
   ```
   Any silent change to a tool's description or `inputSchema` triggers **`CRITICAL` `TOOL-RUG-001`** and exits with status `1`.

---

## Output Formats

| Flag | Description |
| --- | --- |
| `--format markdown` | *(default)* Human- & agent-readable Markdown summary with severity table, redacted evidence, remediation, and pin status. |
| `--format json` | Structured `ScanReport` JSON (`verdict`, `grade`, `risk_score`, `summary`, `findings`, `pins`, `baseline_diff`). |
| `--format sarif` | OASIS **SARIF 2.1.0** with `security-severity`, CWE tags, regions, and fingerprints for GitHub Code Scanning. |

### GitHub Actions (SARIF Upload)

```yaml
- name: Run 23step-scanner
  run: |
    python3 scanner.py scan . --format sarif --output 23step-results.sarif --fail-on high

- name: Upload SARIF to GitHub Security
  if: always()
  uses: github/codeql-action/upload-sarif@v3
  with:
    sarif_file: 23step-results.sarif
```

---

## CLI Reference

```text
23step-scanner [--version] <subcommand> [options]

Subcommands:
  scan <path>         Auto-detect and statically scan a repo, directory, or file
  skill <path>        Scan an Agent Skill directory (SKILL.md + sibling assets)
  mcp-config <file>   Statically audit an MCP JSON configuration file
  tools-json <file>   Scan saved tools/list JSON (or '-' for stdin) offline
  mcp-stdio           Opt-in live probe of a stdio MCP server (--server NAME -- CMD...)
  mcp-http            Opt-in live probe of a Streamable HTTP/SSE MCP server
  rules list          List all loaded signature rules (markdown or json)
  rules validate      Validate rule pack JSON schemas and regex compilation

Shared Scan Flags:
  --format markdown|json|sarif    Output format (default: markdown)
  --fail-on low|medium|high|critical|none
                                  Exit 1 if any finding >= severity (default: high)
  --emit-pins FILE                Export Watchtower-compatible ToolPin[] JSON
  --baseline FILE                 Compare MCP tool hashes against saved pins.json
  --rules PATH                    Load extra custom rule pack JSON file/dir (repeatable)
  --no-builtin-rules              Disable built-in packs (use only --rules + structural checks)
  -o, --output FILE               Write report to FILE instead of stdout
```

### Risk Score & Grading

| Score | Grade | Verdict |
| --- | --- | --- |
| `0` | **A** | `PASS` |
| `1–15` *(low/info only)* | **B** | `PASS` |
| `1–34` *(medium/high, no critical)* | **B–C** | `WARN` |
| `35–59` *(or any critical)* | **D** | `FAIL` |
| `60–100` | **F** | `FAIL` |

Weights use per-rule diminishing returns (`critical`: 40/+10 cap 70, `high`: 20/+6 cap 45, `medium`: 8/+3 cap 20, `low`: 3/+1 cap 8, `info`: 0), capped at 100.

---

## Custom Rules & Contributing

Signature packs live in [`rules/`](rules/):

- [`rules/prompt_injection.json`](rules/prompt_injection.json) (`PI-*`)
- [`rules/mcp_security.json`](rules/mcp_security.json) (`MCP-*`)
- [`rules/secrets_and_creds.json`](rules/secrets_and_creds.json) (`SEC-*`)
- [`rules/supply_chain.json`](rules/supply_chain.json) (`SC-*`)
- [`rules/hooks_and_rules.json`](rules/hooks_and_rules.json) (`HR-*`)

Pass your own rules without forking:

```bash
23step-scanner scan ./repo --rules ./my-org-rules.json
```

See [CONTRIBUTING.md](CONTRIBUTING.md) to submit new signatures with positive and negative test fixtures.

## Related Projects

- **[23Step/23step](https://github.com/23Step/23step)** — Open-source local-first AI agent recorder & **23step Watchtower** runtime security engine.
- **[23step.com](https://23step.com)** — Documentation and project overview.

## License

[MIT](LICENSE) © 2026 23step
