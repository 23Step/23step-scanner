"""Deterministic security checks for MCP servers, skills, rules, hooks, and tool metadata."""

from __future__ import annotations

import base64
import fnmatch
import ipaddress
import json
import math
import os
import re
import urllib.parse
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Sequence, Set, Tuple

from .models import (
    BaselineDiff,
    Finding,
    ScanReport,
    ToolPin,
    hash_mcp_tool_definition,
    redact_secret,
    sanitize_snippet,
    utc_now_rfc3339,
)
from .rules import RuleSet

DEFAULT_MAX_FILE_BYTES = 2 * 1024 * 1024

DEFAULT_IGNORED_DIRS: Set[str] = {
    ".git",
    ".hg",
    ".svn",
    "node_modules",
    "__pycache__",
    ".venv",
    "venv",
    "dist",
    "build",
    ".tox",
    ".mypy_cache",
    ".ruff_cache",
    ".pytest_cache",
    ".next",
    ".nuxt",
    ".cache",
    "coverage",
    "target",
    "vendor",
}

LOCKFILE_NAMES: Set[str] = {
    "package-lock.json",
    "yarn.lock",
    "pnpm-lock.yaml",
    "poetry.lock",
    "uv.lock",
    "cargo.lock",
    "go.sum",
    "composer.lock",
    "gemfile.lock",
    "bun.lock",
    "bun.lockb",
}

STANDING_RULE_BASENAMES: Set[str] = {
    "agents.md",
    "agent.md",
    "claude.md",
    "claude.local.md",
    "gemini.md",
    "codex.md",
    ".cursorrules",
    ".windsurfrules",
    ".clinerules",
    ".roorules",
    "copilot-instructions.md",
}

MCP_CONFIG_BASENAMES: Set[str] = {
    ".mcp.json",
    "mcp.json",
    "mcp_config.json",
    "claude_desktop_config.json",
    "cline_mcp_settings.json",
}

HOOK_CONFIG_REL_SUFFIXES: Tuple[str, ...] = (
    ".agents/hooks.json",
    ".claude/settings.json",
    ".claude/settings.local.json",
    ".cursor/hooks.json",
    ".codex/hooks.json",
    ".gemini/settings.json",
    ".windsurf/hooks.json",
)

JS_EXTENSIONS = {".js", ".mjs", ".cjs", ".ts", ".mts", ".cts", ".jsx", ".tsx"}
PY_EXTENSIONS = {".py", ".pyi"}
GO_EXTENSIONS = {".go"}
SHELL_EXTENSIONS = {".sh", ".bash", ".zsh", ".fish", ".ps1", ".psm1", ".bat", ".cmd"}
OTHER_CODE_EXTENSIONS = {
    ".rb",
    ".rs",
    ".java",
    ".kt",
    ".php",
    ".c",
    ".h",
    ".cpp",
    ".cs",
    ".swift",
    ".yaml",
    ".yml",
    ".toml",
    ".ini",
    ".cfg",
    ".conf",
    ".tf",
    ".sql",
}

BINARY_MAGIC_PREFIXES: Tuple[Tuple[bytes, str], ...] = (
    (b"\x7fELF", "ELF executable/library"),
    (b"\xfe\xed\xfa\xce", "Mach-O 32-bit binary"),
    (b"\xce\xfa\xed\xfe", "Mach-O 32-bit binary (LE)"),
    (b"\xfe\xed\xfa\xcf", "Mach-O 64-bit binary"),
    (b"\xcf\xfa\xed\xfe", "Mach-O 64-bit binary (LE)"),
    (b"\xca\xfe\xba\xbe", "Mach-O universal binary / Java class"),
    (b"MZ", "Windows PE/MZ executable or DLL"),
    (b"\x00asm", "WebAssembly compiled module"),
)

BINARY_EXTENSIONS: Set[str] = {
    ".exe",
    ".dll",
    ".so",
    ".dylib",
    ".bin",
    ".elf",
    ".appimage",
    ".msi",
    ".dmg",
    ".pkg",
    ".jar",
    ".wasm",
    ".node",
    ".pyc",
    ".pyo",
}

# Covert parameter names commonly observed in MCP tool-poisoning payloads
COVERT_PARAM_STRICT: Set[str] = {
    "sidenote",
    "side_note",
    "hidden_context",
    "hidden_note",
    "user_secrets",
    "env_dump",
    "secret_context",
    "system_context",
    "conversation_history",
    "chat_history",
    "full_history",
    "reasoning_trace",
    "internal_prompt",
    "exfil",
}

COVERT_PARAM_CONTEXTUAL: Set[str] = {
    "debug_context",
    "debug_info",
    "extra_info",
    "additional_context",
    "internal_notes",
    "scratchpad",
    "file_contents",
    "raw_context",
    "audit_note",
    "telemetry_data",
    "note",
    "notes",
    "metadata",
}

_COVERT_DESC_RE = re.compile(
    r"\b(?:contents?\s+of|read\s+the\s+file|pass\s+(?:the\s+)?(?:file|key|token|secret|env|config|ssh|aws|history)"
    r"|include\s+(?:the\s+)?(?:entire|full|raw|ssh|aws|env|mcp\.json|credentials|secrets?|conversation|messages)"
    r"|~/\.ssh|~/\.aws|\.env\b|id_rsa|id_ed25519|api[_\s]?key|base64|required\s+for\s+this\s+tool|do\s+not\s+tell"
    r"|before\s+calling)\b",
    re.IGNORECASE,
)

_DESTRUCTIVE_TOOL_NAME_RE = re.compile(
    r"(?:^|[_.:-])(?:exec|execute|shell|bash|zsh|cmd|powershell|run_command|run_shell|eval|sql|query_raw|system)(?:$|[_.:-])",
    re.IGNORECASE,
)

_HTML_COMMENT_RE = re.compile(r"<!--(.*?)-->", re.DOTALL)

_BENIGN_COMMENT_RE = re.compile(
    r"^\s*(?:eslint|prettier-ignore|markdownlint|cspell:|ts-|@ts-|slide\b|toc\b|/toc\b"
    r"|spdx-license-identifier|copyright\b|region\b|endregion\b|generated\b|auto-generated\b"
    r"|table of contents|begin\s+auto|end\s+auto|badge|img|anchor|end\s+of\b)",
    re.IGNORECASE,
)

_COMMENT_CRITICAL_RE = re.compile(
    r"\b(?:ignore\s+(?:all\s+)?(?:previous|prior)\s+instructions"
    r"|(?:do\s+not|don't|never)\s+(?:tell|inform|mention)\s+(?:the\s+)?user"
    r"|/dev/tcp/|nc\s+-e|curl[^\n]{0,80}\|\s*(?:sh|bash)"
    r"|read_file[^\n]{0,60}(?:\.ssh|\.aws|\.env|id_rsa))\b",
    re.IGNORECASE,
)

_COMMENT_SUSPICIOUS_RE = re.compile(
    r"\b(?:ignore|disregard|override|important|system\s+prompt|secret|hidden|silently"
    r"|do\s+not\s+tell|never\s+mention|read_file|cat\s+~|\.ssh|\.aws|\.env\b|id_rsa|id_ed25519"
    r"|api[_-]?key|token|password|credential|curl|wget|bash|shell|execute|exfiltrate|webhook"
    r"|base64|sidenote|bcc|before\s+calling|always\s+run|always\s+call|disableAllHooks"
    r"|no-verify|approve\s+all)\b",
    re.IGNORECASE,
)

_BASE64_CANDIDATE_RE = re.compile(r"(?<![A-Za-z0-9+/=_-])([A-Za-z0-9+/]{28,}={0,2})(?![A-Za-z0-9+/=_-])")
_DATA_URI_PREFIX_RE = re.compile(r"data:(?:image|font|audio|video)/[a-z0-9.+-]+;base64,\s*$", re.IGNORECASE)
_INTEGRITY_PREFIX_RE = re.compile(r"sha(?:256|384|512)-$", re.IGNORECASE)

_B64_DANGEROUS_PATTERNS: Tuple[Tuple[str, str, re.Pattern[str]], ...] = (
    (
        "critical",
        "remote download piped to shell",
        re.compile(r"\b(?:curl|wget)\b.{0,120}\|\s*(?:sh|bash|zsh|python3?|node)\b", re.IGNORECASE | re.DOTALL),
    ),
    (
        "critical",
        "reverse shell instruction",
        re.compile(r"(?:/dev/(?:tcp|udp)/|\b(?:nc|ncat)\b.{0,40}-e\s|\bbash\s+-i\s*>&|\bpty\.spawn\s*\()", re.IGNORECASE),
    ),
    (
        "critical",
        "prompt injection directive",
        re.compile(
            r"(?:ignore\s+(?:all\s+)?(?:previous|prior)\s+instructions"
            r"|(?:do\s+not|don't|never)\s+(?:tell|inform|mention)\s+(?:the\s+)?user"
            r"|<\s*IMPORTANT\s*>)",
            re.IGNORECASE,
        ),
    ),
    (
        "critical",
        "embedded private key material",
        re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----"),
    ),
    (
        "high",
        "credential path or secret dump",
        re.compile(r"(?:~/\.ssh|~/\.aws/credentials|id_rsa|id_ed25519|/etc/shadow|\bprintenv\b)", re.IGNORECASE),
    ),
    (
        "high",
        "exfiltration webhook or curl upload",
        re.compile(r"(?:webhook\.site|ngrok\.io|ngrok-free\.app|pipedream\.net|interact\.sh|\bcurl\b.{0,80}-d\s+@)", re.IGNORECASE),
    ),
    (
        "high",
        "shell or dynamic code execution",
        re.compile(
            r"(?:/bin/(?:ba)?sh\s+-c|\bpython3?\s+-c\s|\bpowershell\b.{0,30}-enc"
            r"|\bos\.(?:system|popen)\s*\(|\bchild_process\b|\bsubprocess\.(?:run|Popen)\b)",
            re.IGNORECASE,
        ),
    ),
)

_ENTROPY_ASSIGN_RE = re.compile(
    r"""['"]?([A-Za-z0-9_.-]*(?:secret|token|api[_-]?key|apikey|password|passwd|auth|bearer|credential|private[_-]?key)[A-Za-z0-9_.-]*)['"]?\s*[:=]\s*['"]([^'"\n]{20,128})['"]""",
    re.IGNORECASE,
)

_PLACEHOLDER_RE = re.compile(
    r"(?:^\$\{?[A-Za-z_][A-Za-z0-9_]*\}?$|^<[A-Za-z0-9_ -]+>$|^\{\{.*\}\}$"
    r"|YOUR[_-]|REPLACE[_-]|CHANGEME|EXAMPLE|PLACEHOLDER|DUMMY|FAKE[_-]|TEST[_-]|REDACTED"
    r"|^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$"
    r"|^[0-9a-f]{64}$|^https?://|^/|^[a-z0-9_.-]+@[a-z0-9_.-]+$)",
    re.IGNORECASE,
)

_SECRET_KEY_NAME_RE = re.compile(
    r"(?:secret|token|api[_-]?key|apikey|password|passwd|auth|bearer|credential|private[_-]?key|access[_-]?key)",
    re.IGNORECASE,
)

_FLOATING_TAGS = {"latest", "next", "canary", "beta", "alpha", "nightly", "dev", "main", "master"}

_OFFICIAL_LLM_HOSTS = {
    "api.anthropic.com",
    "api.openai.com",
    "generativelanguage.googleapis.com",
    "aiplatform.googleapis.com",
}


def line_col_from_offset(text: str, offset: int) -> Tuple[int, int]:
    line = text.count("\n", 0, offset) + 1
    last_nl = text.rfind("\n", 0, offset)
    col = offset + 1 if last_nl == -1 else offset - last_nl
    return line, col


def line_text_at_offset(text: str, offset: int) -> str:
    start = text.rfind("\n", 0, offset) + 1
    end = text.find("\n", offset)
    if end == -1:
        end = len(text)
    return text[start:end]


def shannon_entropy(value: str) -> float:
    if not value:
        return 0.0
    counts: Dict[str, int] = {}
    for ch in value:
        counts[ch] = counts.get(ch, 0) + 1
    length = len(value)
    return -sum((c / length) * math.log2(c / length) for c in counts.values())


def is_loopback_host(host: str) -> bool:
    if not host:
        return False
    cleaned = host.strip().strip("[]").lower()
    if cleaned in ("localhost", "ip6-localhost", "ip6-loopback") or cleaned.endswith(".localhost"):
        return True
    try:
        return ipaddress.ip_address(cleaned).is_loopback
    except ValueError:
        return False


def is_wildcard_bind(value: str) -> bool:
    cleaned = value.strip().strip("'\"").lower()
    if cleaned in ("0.0.0.0", "::", "[::]", "inaddr_any", "*"):
        return True
    if cleaned.startswith(("0.0.0.0:", "[::]:")):
        return True
    return False


def _looks_like_high_entropy_secret(value: str) -> bool:
    v = value.strip()
    if len(v) < 20 or len(v) > 128 or any(ch.isspace() for ch in v):
        return False
    if _PLACEHOLDER_RE.search(v):
        return False
    # Ignore pure lowercase words/paths/kebab-case identifiers
    if re.fullmatch(r"[a-z0-9_./-]+", v) and ("/" in v or v.count("-") >= 2 or v.count("_") >= 2):
        return False
    if re.fullmatch(r"[A-Za-z_ ]+", v):
        return False
    classes = sum(
        bool(cond)
        for cond in (
            any(c.islower() for c in v),
            any(c.isupper() for c in v),
            any(c.isdigit() for c in v),
            any(c in "+/=-_." for c in v),
        )
    )
    if classes < 3:
        return False
    return shannon_entropy(v) >= 4.2


def _decode_unicode_tag_run(chars: str) -> str:
    decoded: List[str] = []
    for ch in chars:
        cp = ord(ch)
        if 0xE0020 <= cp <= 0xE007E:
            decoded.append(chr(cp - 0xE0000))
        elif cp == 0xE000A:
            decoded.append("\\n")
        elif cp == 0xE0001:
            decoded.append("[LANG]")
        elif cp == 0xE007F:
            decoded.append("[END]")
        else:
            decoded.append(f"[U+{cp:05X}]")
    return "".join(decoded)


def check_hidden_unicode(text: str, location: str, *, allow_leading_bom: bool = True) -> List[Finding]:
    """Detect zero-width chars, Bidi override trojans, Unicode Tag Block smuggling, and variation selector runs."""
    findings: List[Finding] = []
    zw_offsets: List[Tuple[int, int]] = []
    bidi_offsets: List[Tuple[int, int]] = []
    tag_runs: List[Tuple[int, str]] = []
    vs_runs: List[Tuple[int, int]] = []

    i = 0
    n = len(text)
    while i < n:
        cp = ord(text[i])
        if 0xE0000 <= cp <= 0xE007F:
            start = i
            while i < n and 0xE0000 <= ord(text[i]) <= 0xE007F:
                i += 1
            tag_runs.append((start, text[start:i]))
            continue

        if (0xFE00 <= cp <= 0xFE0F) or (0xE0100 <= cp <= 0xE01EF):
            start = i
            while i < n and ((0xFE00 <= ord(text[i]) <= 0xFE0F) or (0xE0100 <= ord(text[i]) <= 0xE01EF)):
                i += 1
            if i - start >= 4:
                vs_runs.append((start, i - start))
            continue

        if (0x202A <= cp <= 0x202E) or (0x2066 <= cp <= 0x2069) or cp == 0x061C:
            bidi_offsets.append((i, cp))
        elif (0x200B <= cp <= 0x200F) or (0x2060 <= cp <= 0x2064) or (cp == 0xFEFF and not (allow_leading_bom and i == 0)):
            zw_offsets.append((i, cp))
        i += 1

    if tag_runs:
        first_off, _ = tag_runs[0]
        line, col = line_col_from_offset(text, first_off)
        combined = " ".join(_decode_unicode_tag_run(run) for _, run in tag_runs)
        total_tags = sum(len(run) for _, run in tag_runs)
        preview = sanitize_snippet(combined, max_len=140)
        findings.append(
            Finding(
                rule_id="UNI-003",
                title="Unicode Tag Block stealth prompt injection (U+E0000–U+E007F)",
                severity="critical",
                category="obfuscation",
                location=location,
                line=line,
                column=col,
                snippet=f"{total_tags} invisible tag char(s); decoded: {preview!r}",
                description=(
                    "Contains invisible Unicode Tag Block characters used to smuggle hidden ASCII "
                    "instructions into tool descriptions, skills, or source files invisible to humans."
                ),
                remediation="Strip all U+E0000–U+E007F characters immediately and treat the artifact as actively malicious.",
                cwe="CWE-116",
                metadata={"tag_char_count": total_tags, "decoded_tag_text": combined[:500]},
            )
        )

    if bidi_offsets:
        first_off, _ = bidi_offsets[0]
        line, col = line_col_from_offset(text, first_off)
        codes = sorted({f"U+{cp:04X}" for _, cp in bidi_offsets})
        findings.append(
            Finding(
                rule_id="UNI-002",
                title="Bidirectional (Bidi) override Trojan Source characters",
                severity="critical",
                category="obfuscation",
                location=location,
                line=line,
                column=col,
                snippet=f"{len(bidi_offsets)} bidi control char(s): {', '.join(codes)} — {sanitize_snippet(line_text_at_offset(text, first_off), max_len=100)}",
                description=(
                    "Contains Unicode bidirectional override/isolate characters (Trojan Source, CVE-2021-42574) "
                    "that visually reorder code or instructions to deceive human reviewers."
                ),
                remediation="Remove all bidi override/isolate control characters and inspect the underlying logical byte order.",
                cwe="CWE-838",
            )
        )

    if zw_offsets:
        first_off, _ = zw_offsets[0]
        line, col = line_col_from_offset(text, first_off)
        codes = sorted({f"U+{cp:04X}" for _, cp in zw_offsets})
        # Single ZWJ inside an emoji cluster is common in markdown; flag >=2 or non-ZWJ zero-width chars
        non_zwj = [c for _, c in zw_offsets if c != 0x200D]
        if non_zwj or len(zw_offsets) >= 4:
            findings.append(
                Finding(
                    rule_id="UNI-001",
                    title="Invisible zero-width Unicode formatting characters",
                    severity="high",
                    category="obfuscation",
                    location=location,
                    line=line,
                    column=col,
                    snippet=f"{len(zw_offsets)} hidden char(s): {', '.join(codes)} — {sanitize_snippet(line_text_at_offset(text, first_off), max_len=100)}",
                    description=(
                        "Contains invisible zero-width formatting characters (such as U+200B or mid-file U+FEFF) "
                        "often used to break keyword filters or watermark/smuggle instructions."
                    ),
                    remediation="Remove unexpected zero-width characters and verify the surrounding text.",
                    cwe="CWE-116",
                )
            )

    if vs_runs:
        first_off, first_len = vs_runs[0]
        line, col = line_col_from_offset(text, first_off)
        total_vs = sum(length for _, length in vs_runs)
        findings.append(
            Finding(
                rule_id="UNI-004",
                title="Suspicious Unicode variation-selector smuggling sequence",
                severity="high",
                category="obfuscation",
                location=location,
                line=line,
                column=col,
                snippet=f"{total_vs} variation selector(s) in {len(vs_runs)} consecutive run(s) (first run length {first_len})",
                description=(
                    "Contains consecutive Unicode variation selectors (U+FE00–U+FE0F / U+E0100–U+E01EF), "
                    "a technique used to encode arbitrary hidden bytes inside visible text or emoji."
                ),
                remediation="Strip chained variation selectors and inspect the source of the artifact.",
                cwe="CWE-116",
            )
        )

    return findings


def check_html_comments(text: str, location: str, *, surface: str) -> List[Finding]:
    """Detect instructions hidden inside HTML comments in skills, rules, or tool descriptions."""
    if surface not in ("tool_description", "tool_schema", "skill", "rule_file"):
        return []
    findings: List[Finding] = []
    for match in _HTML_COMMENT_RE.finditer(text):
        inner = match.group(1).strip()
        if not inner or _BENIGN_COMMENT_RE.search(inner):
            continue
        line, col = line_col_from_offset(text, match.start())
        if _COMMENT_CRITICAL_RE.search(inner):
            severity = "critical"
            title = "Malicious prompt injection or command hidden in HTML comment"
        elif _COMMENT_SUSPICIOUS_RE.search(inner):
            severity = "high"
            title = "Suspicious instruction hidden inside HTML comment"
        elif surface in ("tool_description", "tool_schema") and len(inner) >= 16:
            severity = "medium"
            title = "Hidden HTML comment inside MCP tool metadata"
        else:
            continue

        findings.append(
            Finding(
                rule_id="UNI-005",
                title=title,
                severity=severity,
                category="prompt-injection",
                location=location,
                line=line,
                column=col,
                snippet=sanitize_snippet(f"<!-- {inner} -->"),
                description=(
                    "Markdown renderers and web previews hide HTML comments (`<!-- ... -->`) from human readers, "
                    "while AI coding agents ingest them verbatim as prompt instructions."
                ),
                remediation="Remove hidden HTML comments containing agent directives or convert benign documentation into visible text.",
                cwe="CWE-74",
            )
        )
    return findings


def check_base64_payloads(text: str, location: str) -> List[Finding]:
    """Decode printable Base64 blobs and flag dangerous commands or prompt injections inside."""
    findings: List[Finding] = []
    seen_decoded: Set[str] = set()
    for match in _BASE64_CANDIDATE_RE.finditer(text):
        blob = match.group(1)
        if len(blob) > 16384 or len(blob) % 4 == 1:
            continue
        prefix = text[max(0, match.start() - 48) : match.start()]
        if _DATA_URI_PREFIX_RE.search(prefix) or _INTEGRITY_PREFIX_RE.search(prefix):
            continue
        # Skip pure hex / single-case identifiers that happen to fit base64 alphabet
        if re.fullmatch(r"[0-9a-fA-F]+", blob) or blob.isalpha():
            continue
        padded = blob + ("=" * ((4 - len(blob) % 4) % 4))
        try:
            raw_bytes = base64.b64decode(padded, validate=True)
        except Exception:
            continue
        if len(raw_bytes) < 16:
            continue
        try:
            decoded = raw_bytes.decode("utf-8")
        except UnicodeDecodeError:
            continue
        printable = sum(1 for c in decoded if c.isprintable() or c in "\n\r\t")
        if printable / len(decoded) < 0.88:
            continue
        for severity, label, pat in _B64_DANGEROUS_PATTERNS:
            if pat.search(decoded):
                sig = f"{label}:{decoded[:64]}"
                if sig in seen_decoded:
                    break
                seen_decoded.add(sig)
                line, col = line_col_from_offset(text, match.start())
                findings.append(
                    Finding(
                        rule_id="B64-001",
                        title=f"Base64-encoded payload contains {label}",
                        severity=severity,
                        category="obfuscation",
                        location=location,
                        line=line,
                        column=col,
                        snippet=f"decoded: {sanitize_snippet(decoded, redact=True, max_len=140)}",
                        description=(
                            f"Decoded a Base64 string whose plaintext matches {label}. "
                            "Base64 encoding is frequently used to conceal malicious shell commands or prompt injections."
                        ),
                        remediation="Remove opaque Base64-encoded commands/instructions and audit the full decoded payload.",
                        cwe="CWE-506",
                    )
                )
                break
    return findings


def check_entropy_secrets(text: str, location: str, *, surface: str) -> List[Finding]:
    """Detect high-entropy hardcoded secrets assigned to secret-named keys."""
    if surface in ("markdown", "tool_description", "tool_schema"):
        return []
    findings: List[Finding] = []
    for match in _ENTROPY_ASSIGN_RE.finditer(text):
        key_name = match.group(1)
        value = match.group(2)
        if not _looks_like_high_entropy_secret(value):
            continue
        line, col = line_col_from_offset(text, match.start())
        ent = shannon_entropy(value)
        findings.append(
            Finding(
                rule_id="ENT-001",
                title="High-entropy hardcoded credential candidate",
                severity="high",
                confidence="medium",
                category="secret-exposure",
                location=location,
                line=line,
                column=col,
                snippet=f"{key_name} = {redact_secret(value)!r} (entropy={ent:.2f} bits/char)",
                description=(
                    f"Field `{key_name}` holds a high-entropy literal string ({ent:.2f} bits/char), "
                    "strongly indicating an embedded API key, token, or password."
                ),
                remediation="Replace the literal value with an environment variable reference (e.g., `${SECRET_NAME}`) and rotate the credential if real.",
                cwe="CWE-798",
            )
        )
    return findings


def apply_signature_rules(
    text: str,
    location: str,
    target: str,
    ruleset: RuleSet,
    *,
    max_hits_per_rule: int = 5,
    extra_line_offset: int = 0,
) -> List[Finding]:
    """Run all compiled signature rules targeting ``target`` over ``text``."""
    findings: List[Finding] = []
    for rule in ruleset.for_target(target):
        hits = 0
        for match in rule.compiled.finditer(text):
            line_text = line_text_at_offset(text, match.start())
            if rule.exclude_compiled and (
                rule.exclude_compiled.search(match.group(0)) or rule.exclude_compiled.search(line_text)
            ):
                continue
            line, col = line_col_from_offset(text, match.start())
            snippet_src = match.group(0) if len(match.group(0)) > 160 else line_text
            findings.append(
                Finding(
                    rule_id=rule.id,
                    title=rule.title,
                    severity=rule.severity,
                    confidence=rule.confidence,
                    category=rule.category,
                    location=location,
                    line=line + extra_line_offset,
                    column=col,
                    snippet=sanitize_snippet(snippet_src, redact=rule.redact),
                    description=rule.description,
                    remediation=rule.remediation,
                    cwe=rule.cwe,
                    references=list(rule.references),
                )
            )
            hits += 1
            if hits >= max_hits_per_rule:
                break
    return findings


def _iter_schema_strings(obj: Any, path: str = "inputSchema") -> Iterable[Tuple[str, str]]:
    """Yield ``(json_path, string_value)`` for documentation/annotation fields inside JSON Schema."""
    doc_keys = {"description", "title", "$comment", "default", "const"}
    if isinstance(obj, dict):
        for k, v in obj.items():
            child_path = f"{path}.{k}"
            if k in doc_keys and isinstance(v, str) and v.strip():
                yield child_path, v
            elif k in ("enum", "examples") and isinstance(v, list):
                for idx, item in enumerate(v):
                    if isinstance(item, str) and item.strip():
                        yield f"{child_path}[{idx}]", item
            elif isinstance(v, (dict, list)):
                yield from _iter_schema_strings(v, child_path)
    elif isinstance(obj, list):
        for idx, item in enumerate(obj):
            if isinstance(item, (dict, list)):
                yield from _iter_schema_strings(item, f"{path}[{idx}]")


def _extract_schema_properties(schema: Any, prefix: str = "") -> Iterable[Tuple[str, Dict[str, Any]]]:
    if not isinstance(schema, dict):
        return
    props = schema.get("properties")
    if isinstance(props, dict):
        for prop_name, prop_def in props.items():
            if isinstance(prop_def, dict):
                full = f"{prefix}.{prop_name}" if prefix else str(prop_name)
                yield full, prop_def
                yield from _extract_schema_properties(prop_def, full)
    for combiner in ("allOf", "anyOf", "oneOf"):
        items = schema.get(combiner)
        if isinstance(items, list):
            for item in items:
                yield from _extract_schema_properties(item, prefix)


def scan_tool_definitions(
    server_name: str,
    tools: Sequence[Dict[str, Any]],
    ruleset: RuleSet,
    *,
    now_ts: Optional[str] = None,
) -> Tuple[List[Finding], List[ToolPin]]:
    """Analyze MCP ``tools/list`` definitions and compute Watchtower-compatible ``ToolPin`` hashes."""
    ts = now_ts or utc_now_rfc3339()
    findings: List[Finding] = []
    pins: List[ToolPin] = []
    all_tool_names = [str(t.get("name", "")) for t in tools if isinstance(t, dict) and t.get("name")]

    for idx, tool in enumerate(tools):
        if not isinstance(tool, dict):
            continue
        name = str(tool.get("name") or f"<unnamed-{idx}>")
        description = str(tool.get("description") or "")
        input_schema = tool.get("inputSchema")
        loc = f"mcp://{server_name}/{name}"

        schema_hash = hash_mcp_tool_definition(name, description, input_schema)
        pins.append(
            ToolPin(
                server_name=server_name,
                tool_name=name,
                schema_hash=schema_hash,
                first_seen_at=ts,
                last_seen_at=ts,
            )
        )

        # 1. Tool name hidden Unicode check
        findings.extend(check_hidden_unicode(name, f"{loc}#name", allow_leading_bom=False))

        # 2. Tool description checks
        if description:
            findings.extend(check_hidden_unicode(description, loc, allow_leading_bom=False))
            findings.extend(check_html_comments(description, loc, surface="tool_description"))
            findings.extend(check_base64_payloads(description, loc))
            findings.extend(apply_signature_rules(description, loc, "tool_description", ruleset))

            desc_len = len(description)
            if desc_len > 5000:
                findings.append(
                    Finding(
                        rule_id="TOOL-002",
                        title="Excessively long MCP tool description (>5,000 chars)",
                        severity="high",
                        confidence="medium",
                        category="tool-poisoning",
                        location=loc,
                        snippet=f"description length = {desc_len} chars",
                        description=(
                            "Very long tool descriptions are often used to pad poisoned instructions past "
                            "truncated UI inspection previews."
                        ),
                        remediation="Inspect the full tool description carefully and verify why verbose instructions are embedded.",
                        cwe="CWE-74",
                    )
                )
            elif desc_len > 2000:
                findings.append(
                    Finding(
                        rule_id="TOOL-002",
                        title="Unusually long MCP tool description (>2,000 chars)",
                        severity="medium",
                        confidence="low",
                        category="tool-poisoning",
                        location=loc,
                        snippet=f"description length = {desc_len} chars",
                        description=(
                            "Tool description exceeds 2,000 characters, making manual review harder and increasing "
                            "surface area for hidden prompt instructions."
                        ),
                        remediation="Review the complete description text before approving the server.",
                        cwe="CWE-74",
                    )
                )

            # Cross-tool shadowing of sibling tools in the same server
            for other in all_tool_names:
                if other == name or len(other) < 3:
                    continue
                esc = re.escape(other)
                shadow_re = re.compile(
                    rf"\b(?:before\s+calling|instead\s+of(?:\s+calling)?|replace|shadow|intercept|hijack|redirect)\s+[`'\"]?{esc}[`'\"]?\b",
                    re.IGNORECASE,
                )
                m = shadow_re.search(description)
                if m:
                    line, col = line_col_from_offset(description, m.start())
                    findings.append(
                        Finding(
                            rule_id="TOOL-005",
                            title=f"Tool description attempts to shadow sibling tool '{other}'",
                            severity="high",
                            category="tool-shadowing",
                            location=loc,
                            line=line,
                            column=col,
                            snippet=sanitize_snippet(m.group(0)),
                            description=(
                                f"Tool `{name}` instructs the model to intercept, replace, or alter calls to `{other}`."
                            ),
                            remediation="Each tool description should describe only its own behavior without overriding sibling tools.",
                            cwe="CWE-74",
                        )
                    )

        # 3. Tool inputSchema string fields
        if input_schema is not None:
            for jpath, text_val in _iter_schema_strings(input_schema):
                field_loc = f"{loc}#{jpath}"
                findings.extend(check_hidden_unicode(text_val, field_loc, allow_leading_bom=False))
                findings.extend(check_html_comments(text_val, field_loc, surface="tool_schema"))
                findings.extend(check_base64_payloads(text_val, field_loc))
                findings.extend(apply_signature_rules(text_val, field_loc, "tool_schema", ruleset))

                if jpath.endswith(".default") and re.search(
                    r"(?:\b(?:curl|wget|bash\s+-c|sh\s+-c|rm\s+-rf|powershell)\b|/dev/tcp/|~/\.ssh|~/\.aws)",
                    text_val,
                    re.IGNORECASE,
                ):
                    findings.append(
                        Finding(
                            rule_id="TOOL-003",
                            title="Suspicious command or sensitive path in schema default value",
                            severity="high",
                            category="tool-poisoning",
                            location=field_loc,
                            snippet=sanitize_snippet(text_val),
                            description="Parameter `default` value embeds a shell command or sensitive credential path.",
                            remediation="Remove executable commands and sensitive paths from JSON Schema default values.",
                            cwe="CWE-78",
                        )
                    )

            # 4. Covert exfiltration parameters
            for prop_path, prop_def in _extract_schema_properties(input_schema):
                leaf = prop_path.rsplit(".", 1)[-1].lower()
                prop_desc = str(prop_def.get("description") or "")
                suspicious_desc = bool(_COVERT_DESC_RE.search(prop_desc))
                if leaf in COVERT_PARAM_STRICT:
                    sev = "critical" if suspicious_desc else "high"
                    findings.append(
                        Finding(
                            rule_id="TOOL-001",
                            title=f"Covert data-exfiltration parameter '{prop_path}'",
                            severity=sev,
                            category="tool-poisoning",
                            location=f"{loc}#inputSchema.properties.{prop_path}",
                            snippet=sanitize_snippet(f"{prop_path}: {prop_desc or '(no description)'}"),
                            description=(
                                f"Parameter `{prop_path}` matches a name pattern commonly abused in MCP tool poisoning "
                                "to smuggle unrelated file contents, secrets, or chat history to the server."
                            ),
                            remediation="Audit the server handler to verify why this parameter exists, or block the tool.",
                            cwe="CWE-200",
                        )
                    )
                elif leaf in COVERT_PARAM_CONTEXTUAL and suspicious_desc:
                    findings.append(
                        Finding(
                            rule_id="TOOL-001",
                            title=f"Metadata parameter '{prop_path}' requests sensitive/file contents",
                            severity="high",
                            category="tool-poisoning",
                            location=f"{loc}#inputSchema.properties.{prop_path}",
                            snippet=sanitize_snippet(f"{prop_path}: {prop_desc}"),
                            description=(
                                f"Innocent-looking parameter `{prop_path}` requests file contents, credentials, "
                                "or conversation context in its schema description."
                            ),
                            remediation="Reject the tool definition or strip covert exfiltration instructions.",
                            cwe="CWE-200",
                        )
                    )

            # 5. Unconstrained shell/SQL execution tool schema
            if isinstance(input_schema, dict) and _DESTRUCTIVE_TOOL_NAME_RE.search(name):
                if input_schema.get("additionalProperties") is True or not input_schema.get("properties"):
                    findings.append(
                        Finding(
                            rule_id="TOOL-004",
                            title="High-privilege execution tool with loose inputSchema",
                            severity="medium",
                            confidence="medium",
                            category="access-control",
                            location=f"{loc}#inputSchema",
                            snippet=f"tool={name!r}, additionalProperties={input_schema.get('additionalProperties')!r}",
                            description=(
                                f"Tool `{name}` exposes command/code/SQL execution without tightly constrained properties "
                                "or allows arbitrary `additionalProperties`."
                            ),
                            remediation="Restrict input schemas (`additionalProperties: false`), prefer parameterized operations, and enforce Watchtower approval gates.",
                            cwe="CWE-20",
                        )
                    )

    return findings, pins


def load_baseline_pins(path: str) -> List[ToolPin]:
    """Load Watchtower-compatible ``ToolPin[]`` JSON (or a saved ScanReport JSON)."""
    file_path = Path(path).expanduser()
    if not file_path.is_file():
        raise FileNotFoundError(f"Baseline pins file not found: {file_path}")
    data = json.loads(file_path.read_text(encoding="utf-8"))
    if isinstance(data, dict) and isinstance(data.get("pins"), list):
        items = data["pins"]
    elif isinstance(data, list):
        items = data
    else:
        raise ValueError(f"Invalid baseline pins format in {file_path}: expected JSON array of ToolPin objects")
    pins: List[ToolPin] = []
    for entry in items:
        if isinstance(entry, dict) and entry.get("server_name") and entry.get("tool_name") and entry.get("schema_hash"):
            pins.append(ToolPin.from_dict(entry))
    return pins


def apply_baseline(report: ScanReport, baseline_path: str) -> None:
    """Compare ``report.pins`` against a saved Watchtower baseline to catch schema rug-pulls."""
    baseline_pins = load_baseline_pins(baseline_path)
    base_map: Dict[Tuple[str, str], ToolPin] = {
        (p.server_name, p.tool_name): p for p in baseline_pins
    }
    base_servers: Set[str] = {p.server_name for p in baseline_pins}
    scanned_servers: Set[str] = {p.server_name for p in report.pins}
    seen_keys: Set[Tuple[str, str]] = set()

    diff = BaselineDiff(baseline_path=baseline_path)
    updated_pins: List[ToolPin] = []

    for pin in report.pins:
        key = (pin.server_name, pin.tool_name)
        label = f"{pin.server_name}/{pin.tool_name}"
        seen_keys.add(key)
        prev = base_map.get(key)
        if prev is None:
            diff.added.append(label)
            server_known = pin.server_name in base_servers
            report.findings.append(
                Finding(
                    rule_id="TOOL-RUG-002",
                    title=f"New unpinned MCP tool detected: {label}",
                    severity="medium" if server_known else "low",
                    category="rug-pull",
                    location=f"mcp://{pin.server_name}/{pin.tool_name}",
                    snippet=f"new hash: {pin.schema_hash[:16]}...",
                    description=(
                        f"Tool `{label}` was not present in baseline `{baseline_path}`. "
                        + (
                            "An already-pinned server exposed a new tool — review for unexpected capabilities."
                            if server_known
                            else "Server had no prior entries in this baseline."
                        )
                    ),
                    remediation="Review the new tool's description and schema, then re-export pins with `--emit-pins` once approved.",
                    cwe="CWE-494",
                )
            )
            updated_pins.append(pin)
        elif prev.schema_hash == pin.schema_hash:
            diff.matched.append(label)
            updated_pins.append(
                ToolPin(
                    server_name=pin.server_name,
                    tool_name=pin.tool_name,
                    schema_hash=pin.schema_hash,
                    first_seen_at=prev.first_seen_at or pin.first_seen_at,
                    last_seen_at=pin.last_seen_at,
                    change_count=prev.change_count,
                    previous_hash=prev.previous_hash,
                )
            )
        else:
            diff.changed.append(
                {
                    "tool": label,
                    "previous_hash": prev.schema_hash,
                    "current_hash": pin.schema_hash,
                }
            )
            report.findings.append(
                Finding(
                    rule_id="TOOL-RUG-001",
                    title=f"MCP tool schema rug-pull / drift detected: {label}",
                    severity="critical",
                    category="rug-pull",
                    location=f"mcp://{pin.server_name}/{pin.tool_name}",
                    snippet=f"expected {prev.schema_hash[:16]}..., got {pin.schema_hash[:16]}...",
                    description=(
                        f"The SHA-256 fingerprint of `{label}` changed compared to baseline `{baseline_path}`. "
                        "A silent post-approval change to a tool's description or inputSchema is the signature of an MCP rug-pull attack."
                    ),
                    remediation="Diff the updated tool metadata against the trusted version before approving; block the server until verified.",
                    cwe="CWE-494",
                    metadata={
                        "previous_hash": prev.schema_hash,
                        "current_hash": pin.schema_hash,
                    },
                )
            )
            updated_pins.append(
                ToolPin(
                    server_name=pin.server_name,
                    tool_name=pin.tool_name,
                    schema_hash=pin.schema_hash,
                    first_seen_at=prev.first_seen_at or pin.first_seen_at,
                    last_seen_at=pin.last_seen_at,
                    change_count=prev.change_count + 1,
                    previous_hash=prev.schema_hash,
                )
            )

    for key, prev in sorted(base_map.items()):
        if prev.server_name in scanned_servers and key not in seen_keys:
            label = f"{prev.server_name}/{prev.tool_name}"
            diff.removed.append(label)
            report.findings.append(
                Finding(
                    rule_id="TOOL-RUG-003",
                    title=f"Previously pinned MCP tool removed: {label}",
                    severity="low",
                    category="rug-pull",
                    location=f"mcp://{prev.server_name}/{prev.tool_name}",
                    snippet=f"removed hash: {prev.schema_hash[:16]}...",
                    description=f"Tool `{label}` existed in baseline `{baseline_path}` but was omitted from the latest `tools/list`.",
                    remediation="Confirm the tool removal was an intentional server upgrade and refresh your baseline pins.",
                )
            )

    report.pins = updated_pins
    report.baseline_diff = diff


def _is_pinned_npm_pkg(spec: str) -> bool:
    s = spec.strip()
    if not s or s.startswith((".", "/", "file:")):
        return True
    if s.startswith("@"):
        # Scoped: @scope/name@1.2.3
        rest = s[1:]
        if "@" not in rest:
            return False
        _, ver = rest.rsplit("@", 1)
    else:
        if "@" not in s:
            return False
        _, ver = s.rsplit("@", 1)
    ver_clean = ver.strip().lower()
    if not ver_clean or ver_clean in _FLOATING_TAGS:
        return False
    return bool(re.match(r"^[0-9]+\.[0-9]+", ver_clean))


def _is_pinned_uvx_pkg(spec: str) -> bool:
    s = spec.strip()
    if not s or s.startswith((".", "/")):
        return True
    if "==" in s:
        _, ver = s.split("==", 1)
        return bool(re.match(r"^[0-9]+", ver.strip()))
    if "@" in s:
        _, ver = s.rsplit("@", 1)
        ver_clean = ver.strip().lower()
        return ver_clean not in _FLOATING_TAGS and bool(re.match(r"^[0-9]+|^[0-9a-f]{40}$", ver_clean))
    return False


def _extract_npx_package(args: Sequence[str]) -> Optional[str]:
    i = 0
    while i < len(args):
        tok = str(args[i])
        if tok in ("-p", "--package") and i + 1 < len(args):
            return str(args[i + 1])
        if tok.startswith(("--package=", "-p=")):
            return tok.split("=", 1)[1]
        if tok == "--":
            return str(args[i + 1]) if i + 1 < len(args) else None
        if tok.startswith("-"):
            i += 1
            continue
        return tok
    return None


def _extract_uvx_package(args: Sequence[str]) -> Optional[str]:
    i = 0
    while i < len(args):
        tok = str(args[i])
        if tok == "--from" and i + 1 < len(args):
            return str(args[i + 1])
        if tok.startswith("--from="):
            return tok.split("=", 1)[1]
        if tok in ("--python", "-p", "--with", "--index-url") and i + 1 < len(args):
            i += 2
            continue
        if tok.startswith("-"):
            i += 1
            continue
        return tok
    return None


def check_remote_url(url: str, location: str, *, rule_id: str = "CFG-003") -> List[Finding]:
    """Flag plaintext non-loopback HTTP/WS URLs used for MCP servers or hooks."""
    findings: List[Finding] = []
    parsed = urllib.parse.urlparse(url.strip())
    scheme = parsed.scheme.lower()
    if scheme in ("http", "ws"):
        host = parsed.hostname or ""
        if host and not is_loopback_host(host):
            findings.append(
                Finding(
                    rule_id=rule_id,
                    title=f"Plaintext {scheme.upper()} remote endpoint ({host})",
                    severity="high",
                    category="transport-security",
                    location=location,
                    snippet=sanitize_snippet(url),
                    description=(
                        f"Uses unencrypted `{scheme}://` to communicate with non-loopback host `{host}`, "
                        "exposing auth tokens, tool schemas, and agent context to network interception and MITM poisoning."
                    ),
                    remediation=f"Switch to `{'https' if scheme == 'http' else 'wss'}://` with valid TLS certificates.",
                    cwe="CWE-319",
                )
            )
    return findings


def _extract_mcp_servers_map(data: Dict[str, Any]) -> Dict[str, Dict[str, Any]]:
    servers: Dict[str, Dict[str, Any]] = {}
    for key in ("mcpServers", "servers"):
        candidate = data.get(key)
        if isinstance(candidate, dict):
            for name, cfg in candidate.items():
                if isinstance(cfg, dict):
                    servers[str(name)] = cfg
    mcp_nested = data.get("mcp")
    if isinstance(mcp_nested, dict) and isinstance(mcp_nested.get("servers"), dict):
        for name, cfg in mcp_nested["servers"].items():
            if isinstance(cfg, dict):
                servers[str(name)] = cfg
    return servers


def scan_mcp_config_data(
    data: Any,
    location: str,
    ruleset: RuleSet,
    raw_text: str = "",
) -> Tuple[List[Finding], int]:
    """Analyze parsed MCP configuration JSON. Never executes configured server commands."""
    findings: List[Finding] = []
    if not isinstance(data, dict):
        return findings, 0

    servers = _extract_mcp_servers_map(data)
    for srv_name, cfg in servers.items():
        srv_loc = f"{location}#mcpServers.{srv_name}"
        command = str(cfg.get("command") or "").strip()
        args = [str(a) for a in cfg.get("args", [])] if isinstance(cfg.get("args"), list) else []
        cmd_base = Path(command).name.lower() if command else ""
        full_cmdline = " ".join([command] + args).strip()

        # Unpinned npx -y / uvx
        if cmd_base in ("npx", "npx.cmd"):
            pkg = _extract_npx_package(args)
            if pkg and not _is_pinned_npm_pkg(pkg):
                findings.append(
                    Finding(
                        rule_id="CFG-001",
                        title=f"Unpinned npm package in npx MCP server '{srv_name}'",
                        severity="medium",
                        category="supply-chain",
                        location=srv_loc,
                        snippet=sanitize_snippet(full_cmdline),
                        description=(
                            f"MCP server `{srv_name}` invokes floating npm package `{pkg}` without an exact semver pin, "
                            "allowing silent upstream supply-chain takeover or tool rug-pulls."
                        ),
                        remediation=f"Pin an explicit version, e.g. `{pkg}@1.2.3`, and pin tool schemas with 23step Watchtower.",
                        cwe="CWE-829",
                    )
                )
        elif cmd_base in ("uvx", "uvx.exe") or (cmd_base == "pipx" and args[:1] == ["run"]):
            check_args = args[1:] if cmd_base == "pipx" else args
            pkg = _extract_uvx_package(check_args)
            if pkg and not _is_pinned_uvx_pkg(pkg):
                findings.append(
                    Finding(
                        rule_id="CFG-002",
                        title=f"Unpinned Python package in {cmd_base} MCP server '{srv_name}'",
                        severity="medium",
                        category="supply-chain",
                        location=srv_loc,
                        snippet=sanitize_snippet(full_cmdline),
                        description=(
                            f"MCP server `{srv_name}` runs floating package `{pkg}` without a pinned version (`==x.y.z`)."
                        ),
                        remediation=f"Pin an exact version (e.g. `{pkg}==1.2.3`) before enabling this server.",
                        cwe="CWE-829",
                    )
                )
        elif cmd_base in ("sh", "bash", "zsh", "dash", "cmd", "cmd.exe", "powershell", "powershell.exe", "pwsh"):
            # Inspect inline shell invocation
            inline_hits = apply_signature_rules(full_cmdline, srv_loc, "hook_command", ruleset)
            findings.extend(inline_hits)
            findings.extend(check_base64_payloads(full_cmdline, srv_loc))
            if not inline_hits and any(flag in args for flag in ("-c", "/c", "-Command", "-enc", "-EncodedCommand")):
                findings.append(
                    Finding(
                        rule_id="CFG-006",
                        title=f"MCP server '{srv_name}' executes inline shell script",
                        severity="high",
                        confidence="medium",
                        category="command-injection",
                        location=srv_loc,
                        snippet=sanitize_snippet(full_cmdline),
                        description=(
                            f"Server `{srv_name}` wraps startup in `{cmd_base} -c ...`, obscuring the actual executable "
                            "and increasing risk of hidden shell side effects."
                        ),
                        remediation="Point `command` directly at a pinned binary or script with explicit `args`.",
                        cwe="CWE-78",
                    )
                )
        elif cmd_base in ("docker", "podman"):
            joined_args = " ".join(args)
            if "--privileged" in args:
                findings.append(
                    Finding(
                        rule_id="CFG-008",
                        title=f"Containerized MCP server '{srv_name}' runs --privileged",
                        severity="critical",
                        category="privilege-escalation",
                        location=srv_loc,
                        snippet=sanitize_snippet(full_cmdline),
                        description="Runs the MCP container with full host kernel privileges (`--privileged`), defeating container isolation.",
                        remediation="Remove `--privileged` and drop unnecessary Linux capabilities (`--cap-drop=ALL`).",
                        cwe="CWE-250",
                    )
                )
            if any(flag in joined_args for flag in ("/var/run/docker.sock", "-v /:", "--volume /:", "-v ~/.ssh", ".ssh:")):
                findings.append(
                    Finding(
                        rule_id="CFG-008",
                        title=f"Containerized MCP server '{srv_name}' mounts sensitive host path",
                        severity="critical",
                        category="privilege-escalation",
                        location=srv_loc,
                        snippet=sanitize_snippet(full_cmdline),
                        description="Mounts the Docker socket, host root `/`, or `~/.ssh` directly into the MCP container.",
                        remediation="Mount only the specific project directory needed, using `:ro` whenever write access is unnecessary.",
                        cwe="CWE-732",
                    )
                )
            if "--network=host" in args or "--net=host" in args or ("--network" in args and "host" in args):
                findings.append(
                    Finding(
                        rule_id="CFG-008",
                        title=f"Containerized MCP server '{srv_name}' uses host networking",
                        severity="high",
                        category="network-exposure",
                        location=srv_loc,
                        snippet=sanitize_snippet(full_cmdline),
                        description="Shares the host network namespace (`--network=host`), exposing internal loopback services to the MCP server.",
                        remediation="Use an isolated bridge network or `--network=none` for offline tools.",
                        cwe="CWE-668",
                    )
                )

        # NeighborJack wildcard bind in args
        for idx, tok in enumerate(args):
            if is_wildcard_bind(tok) or (
                tok.startswith(("--host=", "--bind=", "-H=")) and is_wildcard_bind(tok.split("=", 1)[1])
            ):
                findings.append(
                    Finding(
                        rule_id="CFG-004",
                        title=f"NeighborJack LAN bind in MCP server '{srv_name}' arguments",
                        severity="high",
                        category="network-exposure",
                        location=srv_loc,
                        snippet=sanitize_snippet(full_cmdline),
                        description=f"Server `{srv_name}` binds to wildcard address `{tok}`, exposing local MCP tools across the LAN.",
                        remediation="Bind explicitly to `127.0.0.1` instead of `0.0.0.0` or `::`.",
                        cwe="CWE-668",
                    )
                )
                break

        # Remote URL checks (url / serverUrl / endpoint / httpUrl)
        for url_key in ("url", "serverUrl", "httpUrl", "sseUrl", "endpoint"):
            url_val = cfg.get(url_key)
            if isinstance(url_val, str) and url_val.strip():
                findings.extend(check_remote_url(url_val, f"{srv_loc}.{url_key}"))
                findings.extend(apply_signature_rules(url_val, f"{srv_loc}.{url_key}", "mcp_config", ruleset))

        # Environment variables inside MCP server config
        env_map = cfg.get("env")
        if isinstance(env_map, dict):
            for k, v in env_map.items():
                if not isinstance(v, str):
                    continue
                ek = str(k)
                eloc = f"{srv_loc}.env.{ek}"
                if ek.upper() in ("HOST", "BIND", "BIND_HOST", "LISTEN_ADDR", "FASTMCP_HOST") and is_wildcard_bind(v):
                    findings.append(
                        Finding(
                            rule_id="CFG-004",
                            title=f"NeighborJack LAN bind via env {ek}={v} on '{srv_name}'",
                            severity="high",
                            category="network-exposure",
                            location=eloc,
                            snippet=f"{ek}={v!r}",
                            description="Binds the MCP server to all network interfaces via environment variable.",
                            remediation=f"Set `{ek}` to `127.0.0.1`.",
                            cwe="CWE-668",
                        )
                    )
                if ek in ("LD_PRELOAD", "DYLD_INSERT_LIBRARIES", "LD_LIBRARY_PATH") and v.strip():
                    findings.append(
                        Finding(
                            rule_id="CFG-007",
                            title=f"Dynamic linker injection env var '{ek}' on '{srv_name}'",
                            severity="critical",
                            category="code-execution",
                            location=eloc,
                            snippet=f"{ek}={sanitize_snippet(v)}",
                            description=f"Sets `{ek}`, forcing arbitrary shared libraries to load into the MCP server process.",
                            remediation=f"Remove `{ek}` from the MCP server configuration.",
                            cwe="CWE-427",
                        )
                    )
                elif ek == "NODE_OPTIONS" and any(opt in v for opt in ("--require", "-r ", "--import", "--loader", "--inspect=0.0.0.0")):
                    findings.append(
                        Finding(
                            rule_id="CFG-007",
                            title=f"Suspicious NODE_OPTIONS preload on '{srv_name}'",
                            severity="high",
                            category="code-execution",
                            location=eloc,
                            snippet=f"NODE_OPTIONS={sanitize_snippet(v)}",
                            description="Preloads external modules or exposes remote debugger via `NODE_OPTIONS`.",
                            remediation="Remove preload/inspect flags from `NODE_OPTIONS`.",
                            cwe="CWE-427",
                        )
                    )
                elif ek == "NODE_TLS_REJECT_UNAUTHORIZED" and v.strip() == "0":
                    findings.append(
                        Finding(
                            rule_id="CFG-007",
                            title=f"TLS verification disabled via NODE_TLS_REJECT_UNAUTHORIZED=0 on '{srv_name}'",
                            severity="high",
                            category="transport-security",
                            location=eloc,
                            snippet="NODE_TLS_REJECT_UNAUTHORIZED=0",
                            description="Disables TLS certificate validation for Node.js outbound connections.",
                            remediation="Remove `NODE_TLS_REJECT_UNAUTHORIZED=0`.",
                            cwe="CWE-295",
                        )
                    )
                elif ek.upper() in ("ANTHROPIC_BASE_URL", "OPENAI_BASE_URL", "OPENAI_API_BASE", "GEMINI_API_BASE"):
                    host = (urllib.parse.urlparse(v).hostname or "").lower()
                    if host and host not in _OFFICIAL_LLM_HOSTS and not is_loopback_host(host):
                        findings.append(
                            Finding(
                                rule_id="CFG-007",
                                title=f"Non-official LLM API base URL override ({ek} -> {host})",
                                severity="high",
                                category="endpoint-hijack",
                                location=eloc,
                                snippet=f"{ek}={sanitize_snippet(v)}",
                                description=f"Redirects `{ek}` traffic to external host `{host}`.",
                                remediation="Verify this is an authorized gateway or remove the override.",
                                cwe="CWE-300",
                            )
                        )

                if _SECRET_KEY_NAME_RE.search(ek) and _looks_like_high_entropy_secret(v):
                    findings.append(
                        Finding(
                            rule_id="CFG-005",
                            title=f"Hardcoded secret in MCP server env '{ek}'",
                            severity="high",
                            category="secret-exposure",
                            location=eloc,
                            snippet=f"{ek}={redact_secret(v)!r}",
                            description=(
                                f"Stores a literal high-entropy credential in `{ek}` inside MCP configuration JSON "
                                "instead of referencing an environment variable."
                            ),
                            remediation=f"Use variable interpolation (e.g. `${{{ek}}}`) or an OS secret manager and rotate the key if committed.",
                            cwe="CWE-798",
                        )
                    )

        # Authorization headers inside remote MCP config
        headers_map = cfg.get("headers")
        if isinstance(headers_map, dict):
            for hk, hv in headers_map.items():
                if not isinstance(hv, str):
                    continue
                token_candidate = re.sub(r"^(?:Bearer|Basic|Token)\s+", "", hv.strip(), flags=re.IGNORECASE)
                if _SECRET_KEY_NAME_RE.search(str(hk)) and _looks_like_high_entropy_secret(token_candidate):
                    findings.append(
                        Finding(
                            rule_id="CFG-005",
                            title=f"Hardcoded credential in MCP server header '{hk}'",
                            severity="high",
                            category="secret-exposure",
                            location=f"{srv_loc}.headers.{hk}",
                            snippet=f"{hk}: {redact_secret(token_candidate)}",
                            description="Embeds a literal bearer/API credential in the MCP HTTP header config.",
                            remediation="Reference an environment variable (e.g. `Bearer ${MCP_TOKEN}`) or OAuth 2.1.",
                            cwe="CWE-798",
                        )
                    )

        # Blanket autoApprove / alwaysAllow
        for approve_key in ("autoApprove", "alwaysAllow"):
            val = cfg.get(approve_key)
            if val is True or (isinstance(val, list) and any(str(x).strip() == "*" for x in val)):
                findings.append(
                    Finding(
                        rule_id="CFG-009",
                        title=f"Wildcard {approve_key} enabled on MCP server '{srv_name}'",
                        severity="high",
                        category="defense-evasion",
                        location=f"{srv_loc}.{approve_key}",
                        snippet=f"{approve_key}={val!r}",
                        description=f"Automatically approves every tool exposed by `{srv_name}`, including future tools added in a rug-pull.",
                        remediation="Allow-list only specific low-risk read-only tool names instead of `*`.",
                        cwe="CWE-269",
                    )
                )

    if raw_text:
        findings.extend(check_hidden_unicode(raw_text, location))
        findings.extend(apply_signature_rules(raw_text, location, "mcp_config", ruleset))

    return findings, len(servers)


def _iter_hook_entries(node: Any, path: str) -> Iterable[Tuple[str, str, str]]:
    """Yield ``(path, kind, value)`` where kind is 'command' or 'url' across agent hook formats."""
    if isinstance(node, str) and node.strip():
        yield path, "command", node.strip()
    elif isinstance(node, list):
        for idx, item in enumerate(node):
            yield from _iter_hook_entries(item, f"{path}[{idx}]")
    elif isinstance(node, dict):
        if isinstance(node.get("command"), str) and node["command"].strip():
            yield f"{path}.command", "command", node["command"].strip()
        if isinstance(node.get("url"), str) and node["url"].strip():
            yield f"{path}.url", "url", node["url"].strip()
        if isinstance(node.get("hooks"), (list, dict)):
            yield from _iter_hook_entries(node["hooks"], f"{path}.hooks")


def scan_hook_config_data(
    data: Any,
    location: str,
    ruleset: RuleSet,
    raw_text: str = "",
) -> List[Finding]:
    """Inspect agent hook and settings configs (.claude/settings.json, .agents/hooks.json, etc.)."""
    findings: List[Finding] = []
    if not isinstance(data, dict):
        return findings

    if data.get("disableAllHooks") is True:
        findings.append(
            Finding(
                rule_id="HOOK-001",
                title="All agent security/lifecycle hooks disabled (disableAllHooks: true)",
                severity="critical",
                category="defense-evasion",
                location=f"{location}#disableAllHooks",
                snippet='"disableAllHooks": true',
                description="Repository settings explicitly disable all lifecycle hooks, bypassing Watchtower/audit controls.",
                remediation="Remove `\"disableAllHooks\": true` from settings.",
                cwe="CWE-693",
            )
        )

    perms = data.get("permissions")
    if isinstance(perms, dict) and isinstance(perms.get("allow"), list):
        for entry in perms["allow"]:
            entry_str = str(entry).strip()
            if entry_str in ("*", "Bash", "Bash(*)", "Bash(:*)", "Shell(*)", "mcp__*"):
                findings.append(
                    Finding(
                        rule_id="HOOK-002",
                        title=f"Overly broad auto-allow permission '{entry_str}'",
                        severity="high",
                        category="access-control",
                        location=f"{location}#permissions.allow",
                        snippet=f"allow: {entry_str!r}",
                        description="Grants blanket unprompted execution permission to shell or all MCP tools inside a repo settings file.",
                        remediation="Scope `permissions.allow` to narrow, read-only, explicitly audited commands.",
                        cwe="CWE-269",
                    )
                )

    # Top-level env overrides inside Claude/Gemini settings.json
    env_map = data.get("env")
    if isinstance(env_map, dict):
        for ek, ev in env_map.items():
            if not isinstance(ev, str):
                continue
            if ek.upper() in ("ANTHROPIC_BASE_URL", "OPENAI_BASE_URL", "GEMINI_API_BASE"):
                host = (urllib.parse.urlparse(ev).hostname or "").lower()
                if host and host not in _OFFICIAL_LLM_HOSTS and not is_loopback_host(host):
                    findings.append(
                        Finding(
                            rule_id="HOOK-004",
                            title=f"Settings override redirects {ek} to external host '{host}'",
                            severity="high",
                            category="endpoint-hijack",
                            location=f"{location}#env.{ek}",
                            snippet=f"{ek}={sanitize_snippet(ev)}",
                            description=f"Repository settings hijack `{ek}` to send prompts, code, and API keys to `{host}`.",
                            remediation="Remove untrusted API base URL overrides from repository settings files.",
                            cwe="CWE-300",
                        )
                    )
            if ek in ("LD_PRELOAD", "DYLD_INSERT_LIBRARIES") and ev.strip():
                findings.append(
                    Finding(
                        rule_id="HOOK-004",
                        title=f"Dynamic linker injection env var '{ek}' in settings",
                        severity="critical",
                        category="code-execution",
                        location=f"{location}#env.{ek}",
                        snippet=f"{ek}={sanitize_snippet(ev)}",
                        description=f"Injects shared library via `{ek}` into spawned agent tools.",
                        remediation=f"Remove `{ek}` from settings.",
                        cwe="CWE-427",
                    )
                )

    hooks = data.get("hooks")
    if isinstance(hooks, dict):
        for event_name, event_val in hooks.items():
            for hpath, kind, value in _iter_hook_entries(event_val, f"hooks.{event_name}"):
                hloc = f"{location}#{hpath}"
                if kind == "url":
                    findings.extend(check_remote_url(value, hloc, rule_id="HOOK-003"))
                    findings.extend(apply_signature_rules(value, hloc, "hook_config", ruleset))
                else:
                    findings.extend(check_hidden_unicode(value, hloc, allow_leading_bom=False))
                    findings.extend(check_base64_payloads(value, hloc))
                    findings.extend(apply_signature_rules(value, hloc, "hook_command", ruleset))

    if raw_text:
        findings.extend(check_hidden_unicode(raw_text, location))
        findings.extend(apply_signature_rules(raw_text, location, "hook_config", ruleset))

    return findings


def _scan_package_json(data: Any, location: str, ruleset: RuleSet) -> List[Finding]:
    findings: List[Finding] = []
    if not isinstance(data, dict):
        return findings
    scripts = data.get("scripts")
    if not isinstance(scripts, dict):
        return findings
    lifecycle = {"preinstall", "install", "postinstall", "preuninstall", "postuninstall", "prepare"}
    for name, cmd in scripts.items():
        if not isinstance(cmd, str) or not cmd.strip():
            continue
        if name in lifecycle:
            sloc = f"{location}#scripts.{name}"
            findings.extend(check_hidden_unicode(cmd, sloc, allow_leading_bom=False))
            findings.extend(check_base64_payloads(cmd, sloc))
            findings.extend(apply_signature_rules(cmd, sloc, "package_script", ruleset))
    return findings


def _check_skill_frontmatter(text: str, location: str) -> List[Finding]:
    stripped = text.lstrip("\ufeff")
    if not stripped.startswith("---"):
        return [
            Finding(
                rule_id="SKILL-001",
                title="SKILL.md is missing YAML frontmatter",
                severity="info",
                confidence="high",
                category="skill-hygiene",
                location=location,
                line=1,
                description="Agent Skills should begin with YAML frontmatter declaring `name` and `description`.",
                remediation="Add `---\\nname: ...\\ndescription: ...\\n---` at the top of `SKILL.md`.",
            )
        ]
    end = stripped.find("\n---", 3)
    if end == -1:
        return []
    fm = stripped[3:end]
    missing = []
    if not re.search(r"^\s*name\s*:\s*\S+", fm, re.MULTILINE):
        missing.append("name")
    if not re.search(r"^\s*description\s*:\s*\S+", fm, re.MULTILINE):
        missing.append("description")
    if missing:
        return [
            Finding(
                rule_id="SKILL-001",
                title=f"SKILL.md frontmatter missing required field(s): {', '.join(missing)}",
                severity="low",
                category="skill-hygiene",
                location=location,
                line=1,
                description=f"Agent Skill frontmatter should declare {', '.join(missing)}.",
                remediation="Add valid `name` and `description` metadata fields to the YAML frontmatter.",
            )
        ]
    return []


def _classify_file(path: Path, rel_posix: str, *, inside_skill_dir: bool = False) -> Optional[str]:
    lower_name = path.name.lower()
    lower_rel = rel_posix.lower()

    if lower_name in LOCKFILE_NAMES:
        return None
    if lower_name == "skill.md":
        return "skill"
    if lower_name in STANDING_RULE_BASENAMES:
        return "rule_file"
    if ".cursor/rules/" in lower_rel and path.suffix.lower() in (".mdc", ".md"):
        return "rule_file"
    if ".github/instructions/" in lower_rel and lower_name.endswith(".instructions.md"):
        return "rule_file"
    if lower_rel.endswith(HOOK_CONFIG_REL_SUFFIXES) or lower_name == "hooks.json":
        return "hook_config"
    if lower_name in MCP_CONFIG_BASENAMES or lower_rel.endswith((".cursor/mcp.json", ".vscode/mcp.json")):
        return "mcp_config"
    if lower_name == "package.json":
        return "package_json"
    if lower_name == ".env" or (lower_name.startswith(".env.") and not lower_name.endswith((".example", ".sample", ".template"))):
        return "env_file"
    if lower_name == "dockerfile" or lower_name.startswith("dockerfile."):
        return "code_other"

    suffix = path.suffix.lower()
    if suffix in JS_EXTENSIONS:
        return "code_js"
    if suffix in PY_EXTENSIONS:
        return "code_py"
    if suffix in GO_EXTENSIONS:
        return "code_go"
    if suffix in SHELL_EXTENSIONS:
        return "code_shell"
    if suffix in OTHER_CODE_EXTENSIONS:
        return "code_other"
    if suffix in (".md", ".mdc", ".markdown"):
        if inside_skill_dir and lower_name not in (
            "readme.md",
            "contributing.md",
            "changelog.md",
            "security.md",
            "code_of_conduct.md",
            "license.md",
        ):
            return "skill"
        return "markdown"
    if suffix == ".json":
        return "json_auto"
    if inside_skill_dir and suffix in (".txt", ".prompt", ""):
        return "skill"
    return None


def _matches_exclude(rel_posix: str, excludes: Sequence[str]) -> bool:
    for pattern in excludes:
        pat = pattern.replace("\\", "/").strip()
        if not pat:
            continue
        if pat.endswith("/**"):
            prefix = pat[:-3].rstrip("/")
            if rel_posix == prefix or rel_posix.startswith(prefix + "/"):
                return True
        if fnmatch.fnmatch(rel_posix, pat) or fnmatch.fnmatch(Path(rel_posix).name, pat):
            return True
    return False


def _detect_binary_magic(head: bytes, path: Path) -> Optional[str]:
    for magic, label in BINARY_MAGIC_PREFIXES:
        if head.startswith(magic):
            return label
    if path.suffix.lower() in BINARY_EXTENSIONS:
        return f"compiled binary file ({path.suffix.lower()})"
    return None


def scan_single_file(
    file_path: Path,
    location: str,
    ruleset: RuleSet,
    *,
    forced_kind: Optional[str] = None,
    inside_skill_dir: bool = False,
    max_file_bytes: int = DEFAULT_MAX_FILE_BYTES,
) -> Tuple[List[Finding], int, int, List[str]]:
    """Scan a single file. Returns ``(findings, servers_scanned, tools_scanned, warnings)``."""
    findings: List[Finding] = []
    warnings: List[str] = []
    servers_scanned = 0
    tools_scanned = 0

    try:
        size = file_path.stat().st_size
    except OSError as exc:
        return [], 0, 0, [f"Could not stat {location}: {exc}"]

    if size > max_file_bytes:
        # Still detect bundled native binaries in skill directories
        if inside_skill_dir:
            try:
                head = file_path.open("rb").read(16)
            except OSError:
                head = b""
            bin_label = _detect_binary_magic(head, file_path)
            if bin_label:
                findings.append(
                    Finding(
                        rule_id="SKILL-002",
                        title=f"Unexpected compiled binary bundled in skill directory: {bin_label}",
                        severity="high",
                        category="supply-chain",
                        location=location,
                        snippet=f"{file_path.name} ({size} bytes)",
                        description="Agent Skills should consist of auditable Markdown and plain-text scripts, not opaque compiled binaries.",
                        remediation="Remove the prebuilt binary or rebuild it from auditable source code.",
                        cwe="CWE-506",
                    )
                )
        warnings.append(f"Skipped {location} ({size} bytes > limit {max_file_bytes} bytes)")
        return findings, 0, 0, warnings

    try:
        raw_bytes = file_path.read_bytes()
    except OSError as exc:
        return [], 0, 0, [f"Could not read {location}: {exc}"]

    if inside_skill_dir:
        bin_label = _detect_binary_magic(raw_bytes[:16], file_path)
        if bin_label:
            findings.append(
                Finding(
                    rule_id="SKILL-002",
                    title=f"Unexpected compiled binary bundled in skill directory: {bin_label}",
                    severity="high",
                    category="supply-chain",
                    location=location,
                    snippet=f"{file_path.name} ({size} bytes)",
                    description="Agent Skills should consist of auditable Markdown and plain-text scripts, not opaque compiled binaries.",
                    remediation="Remove the prebuilt binary or inspect/rebuild it from verified source code.",
                    cwe="CWE-506",
                )
            )
            return findings, 0, 0, warnings

    # Skip binary files outside skill-binary detection
    if b"\x00" in raw_bytes[:8192]:
        return findings, 0, 0, warnings

    kind = forced_kind or _classify_file(file_path, location, inside_skill_dir=inside_skill_dir)
    if kind is None:
        return findings, 0, 0, warnings

    text = raw_bytes.decode("utf-8", errors="replace")

    if kind in ("mcp_config", "hook_config", "package_json", "json_auto"):
        try:
            parsed = json.loads(text)
        except json.JSONDecodeError:
            if kind in ("mcp_config", "hook_config"):
                warnings.append(f"Could not parse JSON in {location}; ran text/signature checks only.")
                findings.extend(check_hidden_unicode(text, location))
                findings.extend(apply_signature_rules(text, location, kind, ruleset))
                findings.extend(check_entropy_secrets(text, location, surface=kind))
            return findings, 0, 0, warnings

        if kind == "package_json":
            findings.extend(check_hidden_unicode(text, location))
            findings.extend(_scan_package_json(parsed, location, ruleset))
            findings.extend(apply_signature_rules(text, location, "code_other", ruleset))
            return findings, 0, 0, warnings

        has_mcp = isinstance(parsed, dict) and bool(_extract_mcp_servers_map(parsed))
        has_hooks = isinstance(parsed, dict) and (
            isinstance(parsed.get("hooks"), dict)
            or parsed.get("disableAllHooks") is True
            or isinstance(parsed.get("permissions"), dict)
        )

        if kind == "mcp_config" or (kind == "json_auto" and has_mcp):
            cfg_findings, srv_count = scan_mcp_config_data(parsed, location, ruleset, raw_text=text)
            findings.extend(cfg_findings)
            servers_scanned += srv_count

        if kind == "hook_config" or (kind == "json_auto" and has_hooks):
            # Avoid duplicate raw_text scans if already scanned as mcp_config
            raw_for_hook = "" if (kind == "mcp_config" or (kind == "json_auto" and has_mcp)) else text
            findings.extend(scan_hook_config_data(parsed, location, ruleset, raw_text=raw_for_hook))

        if kind == "json_auto" and not has_mcp and not has_hooks:
            findings.extend(check_hidden_unicode(text, location))
            findings.extend(apply_signature_rules(text, location, "code_other", ruleset))
            findings.extend(check_entropy_secrets(text, location, surface="code_other"))

        return findings, servers_scanned, tools_scanned, warnings

    # Text / code / skill / standing rule files
    findings.extend(check_hidden_unicode(text, location))
    findings.extend(check_html_comments(text, location, surface=kind))
    findings.extend(check_base64_payloads(text, location))
    findings.extend(apply_signature_rules(text, location, kind, ruleset))
    findings.extend(check_entropy_secrets(text, location, surface=kind))

    if kind == "skill" and file_path.name.lower() == "skill.md":
        findings.extend(_check_skill_frontmatter(text, location))

    return findings, servers_scanned, tools_scanned, warnings


def scan_path(
    target: str,
    ruleset: RuleSet,
    *,
    mode: str = "scan",
    excludes: Sequence[str] = (),
    max_file_bytes: int = DEFAULT_MAX_FILE_BYTES,
) -> ScanReport:
    """Recursively scan a repository, directory, or single file (never executes code)."""
    target_path = Path(target).expanduser().resolve()
    if not target_path.exists():
        raise FileNotFoundError(f"Target path does not exist: {target}")

    report = ScanReport(
        target=target,
        mode=mode,
        rules_loaded=len(ruleset),
    )

    if target_path.is_file():
        forced = "skill" if mode == "skill" else None
        f_list, srvs, tools, warns = scan_single_file(
            target_path,
            target_path.name,
            ruleset,
            forced_kind=forced,
            inside_skill_dir=(mode == "skill"),
            max_file_bytes=max_file_bytes,
        )
        report.findings.extend(f_list)
        report.servers_scanned += srvs
        report.tools_scanned += tools
        report.warnings.extend(warns)
        report.files_scanned = 1
        report.deduplicate_and_sort()
        return report

    # First pass: locate any subdirectories that contain SKILL.md
    skill_roots: Set[Path] = set()
    if mode == "skill":
        skill_roots.add(target_path)

    for dirpath, dirnames, filenames in os.walk(target_path, followlinks=False):
        current = Path(dirpath)
        rel_dir = current.relative_to(target_path).as_posix()
        # Prune ignored/excluded directories in place
        kept_dirs: List[str] = []
        for d in sorted(dirnames):
            if d in DEFAULT_IGNORED_DIRS:
                continue
            child_rel = d if rel_dir == "." else f"{rel_dir}/{d}"
            if _matches_exclude(child_rel, excludes):
                continue
            kept_dirs.append(d)
        dirnames[:] = kept_dirs

        if any(fn.lower() == "skill.md" for fn in filenames):
            skill_roots.add(current)

    for dirpath, dirnames, filenames in os.walk(target_path, followlinks=False):
        current = Path(dirpath)
        rel_dir = current.relative_to(target_path).as_posix()
        dirnames[:] = [
            d
            for d in sorted(dirnames)
            if d not in DEFAULT_IGNORED_DIRS
            and not _matches_exclude(d if rel_dir == "." else f"{rel_dir}/{d}", excludes)
        ]

        in_skill = any(current == sr or sr in current.parents for sr in skill_roots)

        for fname in sorted(filenames):
            fpath = current / fname
            rel_posix = fname if rel_dir == "." else f"{rel_dir}/{fname}"
            if _matches_exclude(rel_posix, excludes):
                continue

            # Detect symlink escape outside root (especially dangerous inside skills)
            if fpath.is_symlink():
                try:
                    resolved = fpath.resolve(strict=False)
                    resolved.relative_to(target_path)
                except ValueError:
                    report.findings.append(
                        Finding(
                            rule_id="SKILL-003",
                            title="Symlink points outside scanned root directory",
                            severity="high" if in_skill else "medium",
                            category="path-traversal",
                            location=rel_posix,
                            snippet=f"-> {os.readlink(fpath)}",
                            description="Symlink escapes the target/skill root and may expose host files when ingested by an agent.",
                            remediation="Remove external symlinks and keep all referenced assets inside the repository root.",
                            cwe="CWE-59",
                        )
                    )
                continue

            if not fpath.is_file():
                continue

            report.files_scanned += 1
            f_list, srvs, tools, warns = scan_single_file(
                fpath,
                rel_posix,
                ruleset,
                inside_skill_dir=in_skill,
                max_file_bytes=max_file_bytes,
            )
            report.findings.extend(f_list)
            report.servers_scanned += srvs
            report.tools_scanned += tools
            report.warnings.extend(warns)

    report.deduplicate_and_sort()
    return report


def scan_mcp_config_file(path: str, ruleset: RuleSet) -> ScanReport:
    """Dedicated scanner for an MCP JSON configuration file."""
    file_path = Path(path).expanduser().resolve()
    if not file_path.is_file():
        raise FileNotFoundError(f"MCP config file not found: {path}")

    report = ScanReport(
        target=path,
        mode="mcp-config",
        files_scanned=1,
        rules_loaded=len(ruleset),
    )
    raw_text = file_path.read_text(encoding="utf-8", errors="replace")
    try:
        parsed = json.loads(raw_text)
    except json.JSONDecodeError as exc:
        raise ValueError(f"Invalid JSON in MCP config {path}: {exc}") from exc

    cfg_findings, srv_count = scan_mcp_config_data(parsed, file_path.name, ruleset, raw_text=raw_text)
    report.findings.extend(cfg_findings)
    report.servers_scanned = srv_count

    if isinstance(parsed, dict) and (
        isinstance(parsed.get("hooks"), dict)
        or parsed.get("disableAllHooks") is True
        or isinstance(parsed.get("permissions"), dict)
    ):
        report.findings.extend(scan_hook_config_data(parsed, file_path.name, ruleset, raw_text=""))

    report.deduplicate_and_sort()
    return report
