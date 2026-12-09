"""Output formatters: Markdown/terminal, JSON, OASIS SARIF 2.1.0, and Watchtower pins."""

from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
from typing import Any, Dict, List, Sequence

from . import __version__
from .models import (
    SARIF_LEVEL,
    SARIF_SECURITY_SEVERITY,
    ScanReport,
    ToolPin,
    VALID_SEVERITIES,
)

REPO_URL = "https://github.com/23Step/23step-scanner"
SARIF_SCHEMA_URL = "https://json.schemastore.org/sarif-2.1.0.json"

_SEVERITY_BADGE = {
    "critical": "CRITICAL",
    "high": "HIGH",
    "medium": "MEDIUM",
    "low": "LOW",
    "info": "INFO",
}


def format_markdown(report: ScanReport) -> str:
    """Render a concise, readable Markdown report suitable for terminals, PRs, and AI agents."""
    counts = report.counts
    score = report.risk_score
    grade = report.grade
    verdict = report.verdict

    lines: List[str] = [
        f"# 23step-scanner Report — `{verdict}` (Grade **{grade}**, Risk Score **{score}/100**)",
        "",
        f"- **Target:** `{report.target}` (`{report.mode}`)",
        f"- **Scanned at:** `{report.scanned_at}`",
        f"- **Coverage:** {report.files_scanned} file(s), {report.servers_scanned} MCP server(s), "
        f"{report.tools_scanned} tool(s), {report.rules_loaded} signature rule(s)",
        f"- **Findings:** {len(report.findings)} total ("
        + ", ".join(f"{counts[s]} {s}" for s in VALID_SEVERITIES)
        + ")",
        "",
    ]

    if report.warnings:
        lines.append("## Warnings")
        lines.append("")
        for warn in report.warnings:
            lines.append(f"- {warn}")
        lines.append("")

    if not report.findings:
        lines.append("No security issues detected by deterministic checks.")
        lines.append("")
    else:
        lines.append("## Findings")
        lines.append("")
        lines.append("| Severity | Rule | Location | Title |")
        lines.append("| --- | --- | --- | --- |")
        for f in report.findings:
            loc = f"{f.location}:{f.line}" if f.line else f.location
            safe_loc = loc.replace("|", "\\|")
            safe_title = f.title.replace("|", "\\|")
            lines.append(f"| **{_SEVERITY_BADGE.get(f.severity, f.severity.upper())}** | `{f.rule_id}` | `{safe_loc}` | {safe_title} |")
        lines.append("")
        lines.append("### Details")
        lines.append("")
        for idx, f in enumerate(report.findings, start=1):
            loc = f"{f.location}:{f.line}" if f.line else f.location
            if f.line and f.column:
                loc = f"{f.location}:{f.line}:{f.column}"
            cwe_part = f" · `{f.cwe}`" if f.cwe else ""
            lines.append(
                f"#### {idx}. [{_SEVERITY_BADGE.get(f.severity, f.severity.upper())}] `{f.rule_id}` — {f.title}"
            )
            lines.append(f"- **Location:** `{loc}` · **Category:** `{f.category}` · **Confidence:** `{f.confidence}`{cwe_part}")
            if f.snippet:
                lines.append(f"- **Evidence:** `{f.snippet.replace('`', chr(39))}`")
            lines.append(f"- **Why it matters:** {f.description}")
            lines.append(f"- **Remediation:** {f.remediation}")
            if f.references:
                lines.append(f"- **References:** {', '.join(f.references)}")
            lines.append("")

    if report.baseline_diff is not None:
        bd = report.baseline_diff
        lines.append("## Baseline Rug-Pull Comparison")
        lines.append("")
        lines.append(
            f"- **Baseline:** `{bd.baseline_path}` — "
            f"**{len(bd.matched)}** matched, **{len(bd.changed)}** changed, "
            f"**{len(bd.added)}** added, **{len(bd.removed)}** removed"
        )
        lines.append("")

    if report.pins:
        changed_set = {c["tool"] for c in (report.baseline_diff.changed if report.baseline_diff else [])}
        added_set = set(report.baseline_diff.added if report.baseline_diff else [])
        lines.append("## MCP Tool Pins (23step Watchtower SHA-256)")
        lines.append("")
        lines.append("| Server | Tool | SHA-256 (prefix) | Status |")
        lines.append("| --- | --- | --- | --- |")
        for pin in report.pins:
            key = f"{pin.server_name}/{pin.tool_name}"
            if report.baseline_diff is None:
                status = "PINNED"
            elif key in changed_set:
                status = "**CHANGED (RUG-PULL)**"
            elif key in added_set:
                status = "NEW"
            else:
                status = "MATCH"
            lines.append(
                f"| `{pin.server_name}` | `{pin.tool_name}` | `{pin.schema_hash[:16]}...` | {status} |"
            )
        lines.append("")
        lines.append(
            "_Tip: pass `--emit-pins pins.json` to export Watchtower-compatible `ToolPin[]` fingerprints "
            "for runtime rug-pull protection in [23Step/23step](https://github.com/23Step/23step)._"
        )
        lines.append("")

    return "\n".join(lines)


def format_json(report: ScanReport) -> str:
    """Serialize ScanReport as formatted JSON."""
    return json.dumps(report.to_dict(), indent=2, ensure_ascii=False) + "\n"


def _sarif_artifact_uri(location: str) -> str:
    # Strip JSON-pointer style '#...' fragment for physical artifact URI
    base = location.split("#", 1)[0]
    return base.replace("\\", "/")


def format_sarif(report: ScanReport) -> str:
    """Render an OASIS SARIF 2.1.0 document compatible with GitHub Code Scanning."""
    rule_entries: List[Dict[str, Any]] = []
    rule_index_map: Dict[str, int] = {}
    results: List[Dict[str, Any]] = []

    for f in report.findings:
        if f.rule_id not in rule_index_map:
            rule_index_map[f.rule_id] = len(rule_entries)
            tags = ["security", f.category]
            if f.cwe:
                tags.append(f"external/cwe/{f.cwe.lower()}")
            rule_def: Dict[str, Any] = {
                "id": f.rule_id,
                "name": f.rule_id.replace("-", "_"),
                "shortDescription": {"text": f.title},
                "fullDescription": {"text": f.description},
                "help": {
                    "text": f"{f.description}\n\nRemediation: {f.remediation}",
                    "markdown": f"{f.description}\n\n**Remediation:** {f.remediation}",
                },
                "defaultConfiguration": {
                    "level": SARIF_LEVEL.get(f.severity, "warning"),
                },
                "properties": {
                    "tags": tags,
                    "precision": f.confidence,
                    "security-severity": SARIF_SECURITY_SEVERITY.get(f.severity, "5.0"),
                },
            }
            if f.references:
                rule_def["helpUri"] = f.references[0]
            rule_entries.append(rule_def)

        msg_text = f.title
        if f.snippet:
            msg_text = f"{f.title} — Evidence: {f.snippet}"
        msg_text = f"{msg_text}. {f.remediation}"

        phys_loc: Dict[str, Any] = {
            "artifactLocation": {"uri": _sarif_artifact_uri(f.location)},
        }
        if f.line is not None and f.line >= 1:
            region: Dict[str, Any] = {"startLine": f.line}
            if f.column is not None and f.column >= 1:
                region["startColumn"] = f.column
            phys_loc["region"] = region

        fp_input = f"{f.rule_id}|{f.location}|{f.line or 0}|{f.snippet}".encode("utf-8")
        fingerprint = hashlib.sha256(fp_input).hexdigest()[:32]

        result_obj: Dict[str, Any] = {
            "ruleId": f.rule_id,
            "ruleIndex": rule_index_map[f.rule_id],
            "level": SARIF_LEVEL.get(f.severity, "warning"),
            "message": {"text": msg_text},
            "locations": [
                {
                    "physicalLocation": phys_loc,
                }
            ],
            "partialFingerprints": {
                "primaryLocationLineHash": fingerprint,
            },
            "properties": {
                "severity": f.severity,
                "category": f.category,
                "confidence": f.confidence,
                "fullLocation": f.location,
            },
        }
        if "#" in f.location:
            result_obj["locations"][0]["logicalLocations"] = [
                {
                    "fullyQualifiedName": f.location,
                    "kind": "member",
                }
            ]
        results.append(result_obj)

    sarif: Dict[str, Any] = {
        "$schema": SARIF_SCHEMA_URL,
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "23step-scanner",
                        "version": __version__,
                        "semanticVersion": __version__,
                        "informationUri": REPO_URL,
                        "rules": rule_entries,
                    }
                },
                "invocations": [
                    {
                        "executionSuccessful": True,
                        "properties": {
                            "target": report.target,
                            "mode": report.mode,
                            "verdict": report.verdict,
                            "grade": report.grade,
                            "risk_score": report.risk_score,
                        },
                    }
                ],
                "results": results,
            }
        ],
    }
    return json.dumps(sarif, indent=2, ensure_ascii=False) + "\n"


def render_report(report: ScanReport, fmt: str) -> str:
    fmt_clean = fmt.strip().lower()
    if fmt_clean == "markdown":
        return format_markdown(report)
    if fmt_clean == "json":
        return format_json(report)
    if fmt_clean == "sarif":
        return format_sarif(report)
    raise ValueError(f"Unsupported output format: {fmt!r} (expected markdown, json, or sarif)")


def write_pins_file(path: str, pins: Sequence[ToolPin]) -> Path:
    """Write Watchtower-compatible ``ToolPin[]`` JSON atomically with mode 0600."""
    out_path = Path(path).expanduser()
    out_path.parent.mkdir(parents=True, exist_ok=True)
    payload = [p.to_watchtower_dict() for p in sorted(pins, key=lambda x: (x.server_name, x.tool_name))]
    data = json.dumps(payload, indent=2, ensure_ascii=False) + "\n"
    tmp_path = out_path.with_name(out_path.name + ".tmp")
    fd = os.open(str(tmp_path), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(data)
    except Exception:
        try:
            tmp_path.unlink()
        except OSError:
            pass
        raise
    os.replace(tmp_path, out_path)
    return out_path
