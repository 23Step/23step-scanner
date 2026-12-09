"""Command-line interface for 23step-scanner."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Dict, List, Optional, Sequence

from . import __version__
from .checks import (
    DEFAULT_MAX_FILE_BYTES,
    apply_baseline,
    check_remote_url,
    scan_mcp_config_file,
    scan_path,
    scan_tool_definitions,
)
from .formatters import render_report, write_pins_file
from .mcp_probe import MCPProbeError, load_tools_json, parse_headers, probe_http, probe_stdio
from .models import ScanReport
from .rules import RuleValidationError, find_builtin_rules_dir, load_rules, validate_rule_paths

FAIL_ON_CHOICES = ("low", "medium", "high", "critical", "none")
FORMAT_CHOICES = ("markdown", "json", "sarif")


def _build_common_scan_parser() -> argparse.ArgumentParser:
    parent = argparse.ArgumentParser(add_help=False)
    parent.add_argument(
        "--format",
        choices=FORMAT_CHOICES,
        default="markdown",
        help="Report output format (default: markdown).",
    )
    parent.add_argument(
        "--fail-on",
        choices=FAIL_ON_CHOICES,
        default="high",
        help="Exit with code 1 when any finding meets or exceeds this severity (default: high; use 'none' for exit 0).",
    )
    parent.add_argument(
        "--emit-pins",
        metavar="FILE",
        help="Write Watchtower-compatible ToolPin[] SHA-256 JSON file.",
    )
    parent.add_argument(
        "--baseline",
        metavar="FILE",
        help="Compare scanned MCP tool definitions against a saved pins.json baseline for rug-pull detection.",
    )
    parent.add_argument(
        "--rules",
        action="append",
        default=[],
        metavar="PATH",
        help="Load additional custom signature rule pack JSON file or directory (repeatable).",
    )
    parent.add_argument(
        "--no-builtin-rules",
        action="store_true",
        help="Skip built-in rules/*.json packs and run only --rules packs plus structural checks.",
    )
    parent.add_argument(
        "-o",
        "--output",
        metavar="FILE",
        help="Write formatted report to FILE instead of stdout.",
    )
    return parent


def build_parser() -> argparse.ArgumentParser:
    common = _build_common_scan_parser()
    parser = argparse.ArgumentParser(
        prog="23step-scanner",
        description=(
            "Deterministic, zero-dependency security scanner for MCP servers, SKILL.md agent skills, "
            "standing repo rules, hook configs, and tool descriptions — companion to 23step Watchtower."
        ),
    )
    parser.add_argument(
        "--version",
        action="version",
        version=f"%(prog)s {__version__}",
    )

    sub = parser.add_subparsers(dest="subcommand", required=True)

    # scan <path>
    p_scan = sub.add_parser(
        "scan",
        parents=[common],
        help="Auto-detect and statically scan a repo, directory, or file (never executes servers).",
    )
    p_scan.add_argument("path", help="Directory or file path to scan.")
    p_scan.add_argument(
        "--exclude",
        action="append",
        default=[],
        metavar="GLOB",
        help="Exclude relative paths matching GLOB (e.g. 'tests/fixtures/**'; repeatable).",
    )
    p_scan.add_argument(
        "--max-file-bytes",
        type=int,
        default=DEFAULT_MAX_FILE_BYTES,
        help=f"Skip files larger than this byte limit (default: {DEFAULT_MAX_FILE_BYTES}).",
    )

    # skill <path>
    p_skill = sub.add_parser(
        "skill",
        parents=[common],
        help="Scan an Agent Skill directory (SKILL.md + sibling scripts/binaries) or single SKILL.md file.",
    )
    p_skill.add_argument("path", help="Path to skill directory or SKILL.md file.")
    p_skill.add_argument(
        "--exclude",
        action="append",
        default=[],
        metavar="GLOB",
        help="Exclude relative paths matching GLOB (repeatable).",
    )
    p_skill.add_argument(
        "--max-file-bytes",
        type=int,
        default=DEFAULT_MAX_FILE_BYTES,
        help=f"Skip files larger than this byte limit (default: {DEFAULT_MAX_FILE_BYTES}).",
    )

    # mcp-config <file>
    p_cfg = sub.add_parser(
        "mcp-config",
        parents=[common],
        help="Audit an MCP JSON config (.mcp.json, claude_desktop_config.json, .cursor/mcp.json) statically.",
    )
    p_cfg.add_argument("file", help="Path to MCP JSON configuration file.")

    # tools-json <file>
    p_tj = sub.add_parser(
        "tools-json",
        parents=[common],
        help="Scan a saved tools/list JSON payload (or '-' for stdin) without executing any server.",
    )
    p_tj.add_argument("file", help="Path to saved tools/list JSON file, or '-' for stdin.")
    p_tj.add_argument(
        "--server",
        help="Override server_name recorded in findings and emitted Watchtower pins.",
    )

    # mcp-stdio (opt-in live probe)
    p_stdio = sub.add_parser(
        "mcp-stdio",
        parents=[common],
        help="Opt-in live probe: launch a stdio MCP server, query tools/list, scan metadata, and compute pins.",
    )
    p_stdio.add_argument("--server", required=True, help="Logical MCP server name (e.g. 'github').")
    p_stdio.add_argument(
        "--timeout",
        type=float,
        default=15.0,
        help="Handshake + tools/list timeout in seconds (default: 15).",
    )
    p_stdio.add_argument(
        "--env",
        action="append",
        default=[],
        metavar="KEY=VAL",
        help="Pass extra environment variable to the probed MCP server (repeatable).",
    )
    p_stdio.add_argument("--cwd", help="Working directory for the probed MCP server process.")
    p_stdio.add_argument(
        "command",
        nargs=argparse.REMAINDER,
        help="Server command after '--' (e.g. -- npx -y @modelcontextprotocol/server-memory@0.6.2).",
    )

    # mcp-http (opt-in live probe)
    p_http = sub.add_parser(
        "mcp-http",
        parents=[common],
        help="Opt-in live probe: query a Streamable HTTP (JSON/SSE) MCP endpoint for tools/list.",
    )
    p_http.add_argument("--server", required=True, help="Logical MCP server name.")
    p_http.add_argument("--url", required=True, help="Remote or local MCP HTTP endpoint URL.")
    p_http.add_argument(
        "--header",
        action="append",
        default=[],
        metavar="NAME:VALUE",
        help="Add HTTP request header, e.g. 'Authorization: Bearer ...' (repeatable).",
    )
    p_http.add_argument(
        "--timeout",
        type=float,
        default=15.0,
        help="HTTP request timeout in seconds (default: 15).",
    )

    # rules list|validate
    p_rules = sub.add_parser("rules", help="Inspect or validate modular JSON signature packs.")
    rules_sub = p_rules.add_subparsers(dest="rules_action", required=True)

    p_rlist = rules_sub.add_parser("list", help="List loaded signature rules.")
    p_rlist.add_argument(
        "--rules",
        action="append",
        default=[],
        metavar="PATH",
        help="Additional custom rule pack JSON file or directory (repeatable).",
    )
    p_rlist.add_argument(
        "--no-builtin-rules",
        action="store_true",
        help="List only rules passed via --rules.",
    )
    p_rlist.add_argument(
        "--format",
        choices=("markdown", "json"),
        default="markdown",
        help="Output format (default: markdown).",
    )

    p_rval = rules_sub.add_parser("validate", help="Validate rule pack JSON schema and regex compilation.")
    p_rval.add_argument(
        "paths",
        nargs="*",
        help="Rule JSON files or directories to validate (defaults to built-in rules/).",
    )

    return parser


def _parse_env_pairs(pairs: Sequence[str]) -> Dict[str, str]:
    out: Dict[str, str] = {}
    for item in pairs:
        if "=" not in item:
            raise ValueError(f"Invalid --env entry (expected KEY=VAL): {item!r}")
        k, v = item.split("=", 1)
        if not k:
            raise ValueError(f"Empty variable name in --env: {item!r}")
        out[k] = v
    return out


def _finalize_and_emit(report: ScanReport, args: argparse.Namespace) -> int:
    if args.baseline:
        apply_baseline(report, args.baseline)
        report.deduplicate_and_sort()

    if args.emit_pins:
        write_pins_file(args.emit_pins, report.pins)

    rendered = render_report(report, args.format)
    if args.output:
        out_path = Path(args.output).expanduser()
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(rendered, encoding="utf-8")
    else:
        sys.stdout.write(rendered)

    return 1 if report.exceeds_threshold(args.fail_on) else 0


def _handle_rules(args: argparse.Namespace) -> int:
    if args.rules_action == "list":
        ruleset = load_rules(args.rules, include_builtin=not args.no_builtin_rules)
        if args.format == "json":
            sys.stdout.write(
                json.dumps(
                    {
                        "count": len(ruleset),
                        "sources": ruleset.sources,
                        "rules": [r.to_summary_dict() for r in ruleset.rules],
                    },
                    indent=2,
                )
                + "\n"
            )
            return 0
        lines = [
            f"# Loaded Signature Rules ({len(ruleset)} total)",
            "",
            "| ID | Severity | Pack | Category | Title |",
            "| --- | --- | --- | --- | --- |",
        ]
        for r in sorted(ruleset.rules, key=lambda x: x.id):
            lines.append(f"| `{r.id}` | **{r.severity.upper()}** | `{r.pack}` | `{r.category}` | {r.title} |")
        lines.append("")
        sys.stdout.write("\n".join(lines))
        return 0

    if args.rules_action == "validate":
        target_paths: List[str] = list(args.paths)
        if not target_paths:
            builtin = find_builtin_rules_dir()
            if builtin is None:
                # Validate embedded fallback rules when installed without share/rules
                rs = load_rules(include_builtin=True)
                sys.stdout.write(f"OK: validated {len(rs)} embedded signature rules.\n")
                return 0
            target_paths = [str(builtin)]
        files_checked, rules_ok, errors = validate_rule_paths(target_paths)
        if errors:
            for err in errors:
                sys.stderr.write(f"ERROR: {err}\n")
            sys.stderr.write(
                f"FAILED: {len(errors)} validation error(s) across {files_checked} file(s).\n"
            )
            return 2
        sys.stdout.write(f"OK: validated {rules_ok} rule(s) across {files_checked} file(s).\n")
        return 0

    return 2


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    try:
        if args.subcommand == "rules":
            return _handle_rules(args)

        ruleset = load_rules(args.rules, include_builtin=not args.no_builtin_rules)

        if args.subcommand == "scan":
            report = scan_path(
                args.path,
                ruleset,
                mode="scan",
                excludes=args.exclude,
                max_file_bytes=args.max_file_bytes,
            )
            return _finalize_and_emit(report, args)

        if args.subcommand == "skill":
            report = scan_path(
                args.path,
                ruleset,
                mode="skill",
                excludes=args.exclude,
                max_file_bytes=args.max_file_bytes,
            )
            return _finalize_and_emit(report, args)

        if args.subcommand == "mcp-config":
            report = scan_mcp_config_file(args.file, ruleset)
            return _finalize_and_emit(report, args)

        if args.subcommand == "tools-json":
            grouped = load_tools_json(args.file, default_server=args.server)
            report = ScanReport(
                target=args.file,
                mode="tools-json",
                files_scanned=0 if args.file == "-" else 1,
                servers_scanned=len(grouped),
                rules_loaded=len(ruleset),
            )
            for srv_name, tools in grouped.items():
                findings, pins = scan_tool_definitions(srv_name, tools, ruleset, now_ts=report.scanned_at)
                report.findings.extend(findings)
                report.pins.extend(pins)
                report.tools_scanned += len(tools)
            report.deduplicate_and_sort()
            return _finalize_and_emit(report, args)

        if args.subcommand == "mcp-stdio":
            cmd = list(args.command)
            if cmd and cmd[0] == "--":
                cmd = cmd[1:]
            if not cmd:
                raise MCPProbeError(
                    "Missing MCP server command. Usage: 23step-scanner mcp-stdio --server <name> -- <cmd...>"
                )
            env_overrides = _parse_env_pairs(args.env)
            tools, _info, warns = probe_stdio(
                cmd,
                timeout=args.timeout,
                env_overrides=env_overrides,
                cwd=args.cwd,
            )
            report = ScanReport(
                target=f"stdio://{args.server} ({' '.join(cmd)})",
                mode="mcp-stdio",
                servers_scanned=1,
                tools_scanned=len(tools),
                rules_loaded=len(ruleset),
                warnings=warns,
            )
            findings, pins = scan_tool_definitions(args.server, tools, ruleset, now_ts=report.scanned_at)
            report.findings.extend(findings)
            report.pins.extend(pins)
            report.deduplicate_and_sort()
            return _finalize_and_emit(report, args)

        if args.subcommand == "mcp-http":
            headers = parse_headers(args.header)
            url_findings = check_remote_url(args.url, f"mcp://{args.server}")
            tools, _info, warns = probe_http(
                args.url,
                headers=headers,
                timeout=args.timeout,
            )
            report = ScanReport(
                target=args.url,
                mode="mcp-http",
                servers_scanned=1,
                tools_scanned=len(tools),
                rules_loaded=len(ruleset),
                warnings=warns,
            )
            report.findings.extend(url_findings)
            findings, pins = scan_tool_definitions(args.server, tools, ruleset, now_ts=report.scanned_at)
            report.findings.extend(findings)
            report.pins.extend(pins)
            report.deduplicate_and_sort()
            return _finalize_and_emit(report, args)

        parser.error(f"Unknown subcommand: {args.subcommand}")
        return 2
    except (FileNotFoundError, ValueError, RuleValidationError, MCPProbeError, OSError) as exc:
        sys.stderr.write(f"23step-scanner error: {exc}\n")
        return 2


if __name__ == "__main__":
    sys.exit(main())
