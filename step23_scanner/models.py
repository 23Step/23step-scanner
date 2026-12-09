"""Core data models, deterministic risk scoring, redaction, and Watchtower tool hashing."""

from __future__ import annotations

import hashlib
import json
import re
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Sequence, Tuple

from . import __version__

SEVERITY_ORDER: Dict[str, int] = {
    "critical": 4,
    "high": 3,
    "medium": 2,
    "low": 1,
    "info": 0,
}

VALID_SEVERITIES = ("critical", "high", "medium", "low", "info")

# Diminishing-return score weights: (first_hit, repeat_hit, per_rule_cap)
SEVERITY_WEIGHTS: Dict[str, Tuple[int, int, int]] = {
    "critical": (40, 10, 70),
    "high": (20, 6, 45),
    "medium": (8, 3, 20),
    "low": (3, 1, 8),
    "info": (0, 0, 0),
}

SARIF_SECURITY_SEVERITY: Dict[str, str] = {
    "critical": "9.5",
    "high": "7.8",
    "medium": "5.3",
    "low": "2.5",
    "info": "0.0",
}

SARIF_LEVEL: Dict[str, str] = {
    "critical": "error",
    "high": "error",
    "medium": "warning",
    "low": "note",
    "info": "note",
}


def utc_now_rfc3339() -> str:
    """Return current UTC timestamp formatted identically to Go's time.RFC3339."""
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _go_json_dumps(value: Any) -> str:
    """Serialize JSON identically to Go's encoding/json.Marshal for primitive/map/slice values.

    - Compact separators (no spaces after ',' or ':')
    - Lexicographically sorted object keys
    - Raw UTF-8 (ensure_ascii=False)
    - HTML-safe escaping of '<', '>', '&' plus JS line terminators U+2028 / U+2029
    """
    raw = json.dumps(value, separators=(",", ":"), ensure_ascii=False, sort_keys=True)
    return (
        raw.replace("<", "\\u003c")
        .replace(">", "\\u003e")
        .replace("&", "\\u0026")
        .replace("\u2028", "\\u2028")
        .replace("\u2029", "\\u2029")
    )


def hash_mcp_tool_definition(
    name: str,
    description: str,
    input_schema: Any = None,
) -> str:
    """Compute the Watchtower-compatible SHA-256 fingerprint of an MCP tool definition.

    Matches Go's ``watchtower.HashMCPToolDefinition(name, description, inputSchema)``:
    canonical JSON struct with ordered keys ``name``, ``description``, and optional
    ``inputSchema`` (omitted only when ``None``), nested map keys sorted, compact
    separators, and Go's ``encoding/json`` escaping of ``<``, ``>``, ``&``.
    """
    parts = [
        f'"name":{_go_json_dumps(name or "")}',
        f'"description":{_go_json_dumps(description or "")}',
    ]
    if input_schema is not None:
        parts.append(f'"inputSchema":{_go_json_dumps(input_schema)}')
    canonical = "{" + ",".join(parts) + "}"
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def redact_secret(value: str, keep_prefix: int = 4, keep_suffix: int = 4) -> str:
    """Mask sensitive token/key text so scanner output never leaks live credentials."""
    cleaned = value.strip()
    if len(cleaned) <= keep_prefix + keep_suffix + 2:
        return "[REDACTED]"
    return f"{cleaned[:keep_prefix]}...{cleaned[-keep_suffix:]}"


_SECRET_VALUE_RE = re.compile(
    r"([\"'=:\s])("
    r"gh[pousr]_[A-Za-z0-9_]{12,}"
    r"|github_pat_[A-Za-z0-9_]{16,}"
    r"|sk-ant-api03-[A-Za-z0-9_-]{16,}"
    r"|sk-(?:proj|svcacct)-[A-Za-z0-9_-]{16,}"
    r"|sk-[A-Za-z0-9]{24,}"
    r"|AIza[0-9A-Za-z_-]{20,}"
    r"|xox[baprs]-[0-9A-Za-z-]{16,}"
    r"|(?:sk|rk)_live_[0-9A-Za-z]{16,}"
    r"|(?:AKIA|ASIA|AGPA|AIDA|AROA|AIPA|ANPA|ANVA)[0-9A-Z]{16}"
    r")"
)


def sanitize_snippet(text: str, *, redact: bool = False, max_len: int = 180) -> str:
    """Normalize whitespace, control chars, and redact secrets inside an evidence snippet."""
    # Replace control chars except newline/tab with readable escape codes
    safe_chars: List[str] = []
    for ch in text:
        cp = ord(ch)
        if ch in ("\n", "\r", "\t"):
            safe_chars.append(" ")
        elif cp < 0x20 or cp == 0x7F:
            safe_chars.append(f"\\x{cp:02x}")
        elif (
            0x200B <= cp <= 0x200F
            or 0x202A <= cp <= 0x202E
            or 0x2060 <= cp <= 0x2069
            or cp == 0xFEFF
            or cp == 0x061C
            or 0xE0000 <= cp <= 0xE007F
        ):
            safe_chars.append(f"[U+{cp:04X}]")
        else:
            safe_chars.append(ch)
    out = re.sub(r"\s+", " ", "".join(safe_chars)).strip()

    # Always redact well-known token prefixes even if caller didn't explicitly pass redact=True
    out = _SECRET_VALUE_RE.sub(lambda m: m.group(1) + redact_secret(m.group(2)), " " + out)[1:]

    if redact:
        if "PRIVATE KEY" in out:
            out = "[REDACTED PEM PRIVATE KEY HEADER]"
        else:
            # Redact quoted literal values or long bare tokens
            out = re.sub(
                r"([\"'])([A-Za-z0-9/+=._-]{16,})(\1)",
                lambda m: f"{m.group(1)}{redact_secret(m.group(2))}{m.group(3)}",
                out,
            )
            out = re.sub(
                r"\b([A-Za-z0-9/+=_-]{28,})\b",
                lambda m: redact_secret(m.group(1)),
                out,
            )

    if len(out) > max_len:
        return out[: max_len - 3] + "..."
    return out


@dataclass
class Finding:
    """Single deterministic security finding produced by 23step-scanner."""

    rule_id: str
    title: str
    severity: str
    category: str
    location: str
    description: str
    remediation: str
    line: Optional[int] = None
    column: Optional[int] = None
    snippet: str = ""
    confidence: str = "high"
    cwe: Optional[str] = None
    references: List[str] = field(default_factory=list)
    metadata: Dict[str, Any] = field(default_factory=dict)

    def sort_key(self) -> Tuple[int, str, int, int, str]:
        return (
            -SEVERITY_ORDER.get(self.severity, 0),
            self.location,
            self.line or 0,
            self.column or 0,
            self.rule_id,
        )

    def to_dict(self) -> Dict[str, Any]:
        data = asdict(self)
        # Drop empty optional fields for clean JSON output
        if data["line"] is None:
            del data["line"]
        if data["column"] is None:
            del data["column"]
        if not data["snippet"]:
            del data["snippet"]
        if not data["cwe"]:
            del data["cwe"]
        if not data["references"]:
            del data["references"]
        if not data["metadata"]:
            del data["metadata"]
        return data


@dataclass
class ToolPin:
    """Watchtower-compatible SHA-256 fingerprint of an MCP tool definition."""

    server_name: str
    tool_name: str
    schema_hash: str
    first_seen_at: str
    last_seen_at: str
    change_count: int = 0
    previous_hash: str = ""

    def to_watchtower_dict(self) -> Dict[str, Any]:
        """Serialize with exact JSON tags matching watchtower.ToolPin in pins.go."""
        out: Dict[str, Any] = {
            "server_name": self.server_name,
            "tool_name": self.tool_name,
            "schema_hash": self.schema_hash,
            "first_seen_at": self.first_seen_at,
            "last_seen_at": self.last_seen_at,
        }
        if self.change_count:
            out["change_count"] = self.change_count
        if self.previous_hash:
            out["previous_hash"] = self.previous_hash
        return out

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "ToolPin":
        return cls(
            server_name=str(data.get("server_name", "")),
            tool_name=str(data.get("tool_name", "")),
            schema_hash=str(data.get("schema_hash", "")),
            first_seen_at=str(data.get("first_seen_at", "")),
            last_seen_at=str(data.get("last_seen_at", "")),
            change_count=int(data.get("change_count", 0) or 0),
            previous_hash=str(data.get("previous_hash", "") or ""),
        )


@dataclass
class BaselineDiff:
    """Summary of MCP tool pin comparison against a saved Watchtower baseline."""

    baseline_path: str
    matched: List[str] = field(default_factory=list)
    added: List[str] = field(default_factory=list)
    changed: List[Dict[str, str]] = field(default_factory=list)
    removed: List[str] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "baseline_path": self.baseline_path,
            "matched_count": len(self.matched),
            "added": self.added,
            "changed": self.changed,
            "removed": self.removed,
        }


def compute_risk_score(findings: Sequence[Finding]) -> int:
    """Compute a deterministic 0-100 risk score with per-rule diminishing returns."""
    per_rule: Dict[str, int] = {}
    for finding in findings:
        first, repeat, cap = SEVERITY_WEIGHTS.get(finding.severity, (0, 0, 0))
        if first == 0:
            continue
        current = per_rule.get(finding.rule_id, 0)
        if current == 0:
            per_rule[finding.rule_id] = min(first, cap)
        else:
            per_rule[finding.rule_id] = min(current + repeat, cap)
    return min(100, sum(per_rule.values()))


def compute_grade_and_verdict(score: int, counts: Dict[str, int]) -> Tuple[str, str]:
    """Derive letter grade (A-F) and verdict (PASS | WARN | FAIL) from score & severity counts."""
    has_critical = counts.get("critical", 0) > 0
    has_high = counts.get("high", 0) > 0
    has_medium = counts.get("medium", 0) > 0

    if score >= 60:
        grade = "F"
    elif score >= 35 or has_critical:
        grade = "D"
    elif score >= 16 or has_high:
        grade = "C"
    elif score >= 1:
        grade = "B"
    else:
        grade = "A"

    if has_critical or score >= 35:
        verdict = "FAIL"
    elif has_high or has_medium or score >= 10:
        verdict = "WARN"
    else:
        verdict = "PASS"

    return grade, verdict


@dataclass
class ScanReport:
    """Complete deterministic output of a 23step-scanner invocation."""

    target: str
    mode: str
    findings: List[Finding] = field(default_factory=list)
    pins: List[ToolPin] = field(default_factory=list)
    files_scanned: int = 0
    tools_scanned: int = 0
    servers_scanned: int = 0
    rules_loaded: int = 0
    scanned_at: str = field(default_factory=utc_now_rfc3339)
    baseline_diff: Optional[BaselineDiff] = None
    warnings: List[str] = field(default_factory=list)

    def deduplicate_and_sort(self) -> None:
        seen = set()
        unique: List[Finding] = []
        for f in self.findings:
            key = (f.rule_id, f.location, f.line, f.snippet)
            if key not in seen:
                seen.add(key)
                unique.append(f)
        unique.sort(key=lambda item: item.sort_key())
        self.findings = unique
        self.pins.sort(key=lambda p: (p.server_name, p.tool_name))

    @property
    def counts(self) -> Dict[str, int]:
        out = {sev: 0 for sev in VALID_SEVERITIES}
        for f in self.findings:
            if f.severity in out:
                out[f.severity] += 1
        return out

    @property
    def risk_score(self) -> int:
        return compute_risk_score(self.findings)

    @property
    def grade(self) -> str:
        return compute_grade_and_verdict(self.risk_score, self.counts)[0]

    @property
    def verdict(self) -> str:
        return compute_grade_and_verdict(self.risk_score, self.counts)[1]

    def exceeds_threshold(self, fail_on: Optional[str]) -> bool:
        if not fail_on or fail_on == "none":
            return False
        threshold = SEVERITY_ORDER.get(fail_on.lower())
        if threshold is None:
            raise ValueError(f"Invalid --fail-on severity: {fail_on}")
        return any(SEVERITY_ORDER.get(f.severity, 0) >= threshold for f in self.findings)

    def to_dict(self) -> Dict[str, Any]:
        counts = self.counts
        score = compute_risk_score(self.findings)
        grade, verdict = compute_grade_and_verdict(score, counts)
        payload: Dict[str, Any] = {
            "scanner": "23step-scanner",
            "version": __version__,
            "schema_version": "1.0.0",
            "scanned_at": self.scanned_at,
            "target": self.target,
            "mode": self.mode,
            "verdict": verdict,
            "grade": grade,
            "risk_score": score,
            "summary": {
                "files_scanned": self.files_scanned,
                "servers_scanned": self.servers_scanned,
                "tools_scanned": self.tools_scanned,
                "rules_loaded": self.rules_loaded,
                "total_findings": len(self.findings),
                "counts": counts,
            },
            "findings": [f.to_dict() for f in self.findings],
            "pins": [p.to_watchtower_dict() for p in self.pins],
        }
        if self.baseline_diff is not None:
            payload["baseline_diff"] = self.baseline_diff.to_dict()
        if self.warnings:
            payload["warnings"] = list(self.warnings)
        return payload
