# Contributing to 23step-scanner

Thank you for helping make the MCP and Agent Skill ecosystem safer! `23step-scanner` is built around **fast, transparent, zero-dependency deterministic checks** — no ML models or third-party runtime packages.

## Quick Dev Setup

Only Python 3.9+ is required:

```bash
git clone https://github.com/23Step/23step-scanner.git
cd 23step-scanner

# Run unit tests
python3 -m unittest discover -s tests -v

# Validate all signature rule packs
python3 scanner.py rules validate

# Self-scan the repository
python3 scanner.py scan . \
  --exclude "tests/fixtures/**" \
  --exclude "tests/fake_mcp_stdio.py" \
  --exclude "tests/test_scanner.py" \
  --exclude "rules/**" \
  --exclude "step23_scanner/checks.py" \
  --exclude "step23_scanner/_fallback_rules.py" \
  --fail-on low
python3 scanner.py skill SKILL.md --fail-on medium
```

## Adding a New Signature Rule

Modular signature packs live in `rules/*.json`:

| File | Prefix | Focus |
| --- | --- | --- |
| `rules/prompt_injection.json` | `PI-*` | Tool poisoning, prompt overrides, concealment, cross-tool shadowing |
| `rules/mcp_security.json` | `MCP-*` | NeighborJack binds, command/SQL injection, eval, TLS, keychain access |
| `rules/secrets_and_creds.json` | `SEC-*` | API keys, PEM private keys, credential file reads, env dumps |
| `rules/supply_chain.json` | `SC-*` | Pipe-to-shell, reverse shells, webhooks/tunnels, persistence, unpinned packages |
| `rules/hooks_and_rules.json` | `HR-*` | Hook/sandbox disabling, `--no-verify`, endpoint hijacking, config tampering |

### 1. Rule JSON Schema

Add an entry inside the `"rules"` array of the appropriate pack:

```json
{
  "id": "SC-010",
  "title": "Short, specific finding title",
  "severity": "high",
  "confidence": "high",
  "category": "supply-chain",
  "targets": ["skill", "code_shell", "hook_command"],
  "pattern": "\\bexample-dangerous-pattern\\b",
  "exclude_pattern": "(?:benign_placeholder)",
  "flags": ["IGNORECASE"],
  "redact": false,
  "description": "Clear explanation of the attack pattern and security impact.",
  "remediation": "Actionable safe alternative for developers and AI agents.",
  "cwe": "CWE-829",
  "references": [
    "https://example.com/advisory"
  ]
}
```

Required fields: `id`, `title`, `severity`, `category`, `targets`, `pattern`, `description`, `remediation`.

Optional fields:
- `confidence`: `"high"` (default), `"medium"`, or `"low"`.
- `flags`: subset of `["IGNORECASE", "MULTILINE", "DOTALL", "ASCII"]`.
- `exclude_pattern`: regex suppressing known benign matches (checked against both the match and its line).
- `redact`: set `true` for any rule that matches secrets/tokens so output snippets are masked.
- `cwe`: CWE identifier (e.g., `"CWE-78"`), included in Markdown and SARIF tags.
- `references`: list of advisory/documentation URLs.

Valid `targets`:
- `tool_description`, `tool_schema`
- `skill`, `rule_file`, `markdown`, `text`
- `hook_command`, `hook_config`, `mcp_config`
- `code_js`, `code_py`, `code_go`, `code_shell`, `code_other`
- `package_script`, `env_file`

### 2. Sync the Embedded Fallback Rules

Because `23step-scanner` can be installed in environments where `share/23step-scanner/rules` data files are unavailable, keep `step23_scanner/_fallback_rules.py` synchronized:

```bash
python3 scripts/sync_fallback_rules.py
```

The unit test suite automatically fails if `rules/*.json` and `_fallback_rules.py` diverge.

### 3. Add Positive AND Negative Test Fixtures

Every new rule PR **must** include:

1. **Positive test(s):** realistic malicious input showing the new rule ID triggers with the expected severity.
2. **Negative test(s):** realistic benign input proving the rule does not false-positive on normal code, prose, or configs.
3. **No catastrophic backtracking (ReDoS):** avoid nested quantifiers like `(.+)+` or unbounded `.*` across multi-megabyte inputs; bound gaps with `[^\n]{0,120}` wherever possible.
4. **No live secrets:** use obviously synthetic dummy values that match structural syntax without containing real credentials.

### 4. Validate Before Opening a PR

```bash
python3 scanner.py rules validate
python3 -m unittest discover -s tests -v
```

## Guidelines

- Keep runtime dependencies at **zero** (Python 3.9+ standard library only).
- Static commands must **never** execute untrusted code or initiate network calls.
- Follow responsible disclosure if reporting a live malicious package or vulnerability in `23step-scanner` itself (`security@23step.com`).
