"""Modular signature pack loader and validator for 23step-scanner."""

from __future__ import annotations

import json
import re
import sys
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Pattern, Sequence, Set, Tuple

from .models import VALID_SEVERITIES

VALID_TARGETS: Set[str] = {
    "tool_description",
    "tool_schema",
    "skill",
    "rule_file",
    "hook_command",
    "hook_config",
    "mcp_config",
    "code_js",
    "code_py",
    "code_go",
    "code_shell",
    "code_other",
    "package_script",
    "env_file",
    "markdown",
    "text",
}

VALID_CONFIDENCE: Set[str] = {"high", "medium", "low"}

FLAG_MAP: Dict[str, int] = {
    "IGNORECASE": re.IGNORECASE,
    "MULTILINE": re.MULTILINE,
    "DOTALL": re.DOTALL,
    "ASCII": re.ASCII,
}


class RuleValidationError(ValueError):
    """Raised when a signature pack JSON file fails schema or regex validation."""


@dataclass(frozen=True)
class SignatureRule:
    """Compiled regex signature loaded from a rules/*.json pack."""

    id: str
    pack: str
    title: str
    severity: str
    category: str
    targets: Tuple[str, ...]
    pattern: str
    compiled: Pattern[str]
    description: str
    remediation: str
    confidence: str = "high"
    cwe: Optional[str] = None
    references: Tuple[str, ...] = ()
    flags: Tuple[str, ...] = ()
    redact: bool = False
    exclude_pattern: Optional[str] = None
    exclude_compiled: Optional[Pattern[str]] = None
    source: str = ""

    def applies_to(self, target: str) -> bool:
        return target in self.targets or "text" in self.targets

    def to_summary_dict(self) -> Dict[str, Any]:
        return {
            "id": self.id,
            "pack": self.pack,
            "severity": self.severity,
            "confidence": self.confidence,
            "category": self.category,
            "targets": list(self.targets),
            "title": self.title,
            "cwe": self.cwe,
            "source": self.source,
        }


@dataclass
class RuleSet:
    """Collection of compiled signature rules indexed by target surface."""

    rules: List[SignatureRule] = field(default_factory=list)
    sources: List[str] = field(default_factory=list)
    _by_target: Dict[str, List[SignatureRule]] = field(default_factory=dict, init=False, repr=False)

    def __post_init__(self) -> None:
        self._rebuild_index()

    def _rebuild_index(self) -> None:
        index: Dict[str, List[SignatureRule]] = {}
        for rule in self.rules:
            for target in rule.targets:
                index.setdefault(target, []).append(rule)
        self._by_target = index

    def for_target(self, target: str) -> List[SignatureRule]:
        direct = self._by_target.get(target, [])
        if target == "text":
            return list(direct)
        generic = self._by_target.get("text", [])
        if not generic:
            return list(direct)
        seen = {r.id for r in direct}
        return list(direct) + [r for r in generic if r.id not in seen]

    def __len__(self) -> int:
        return len(self.rules)


def find_builtin_rules_dir() -> Optional[Path]:
    """Locate the shipped rules/ directory from a git checkout or installed wheel data."""
    candidates = [
        # Repo checkout / editable install
        Path(__file__).resolve().parent.parent / "rules",
        # Installed via [tool.setuptools.data-files] into sys.prefix
        Path(sys.prefix) / "share" / "23step-scanner" / "rules",
        # User scheme / virtualenvs sharing base_prefix
        Path(sys.base_prefix) / "share" / "23step-scanner" / "rules",
    ]
    for candidate in candidates:
        if candidate.is_dir() and any(candidate.glob("*.json")):
            return candidate
    return None


def _compile_flags(raw_flags: Any, ctx: str) -> Tuple[int, Tuple[str, ...]]:
    if raw_flags is None:
        return 0, ()
    if not isinstance(raw_flags, list):
        raise RuleValidationError(f"{ctx}: 'flags' must be a list of strings")
    mask = 0
    names: List[str] = []
    for flag in raw_flags:
        if not isinstance(flag, str) or flag not in FLAG_MAP:
            allowed = ", ".join(sorted(FLAG_MAP))
            raise RuleValidationError(f"{ctx}: invalid regex flag {flag!r} (allowed: {allowed})")
        mask |= FLAG_MAP[flag]
        names.append(flag)
    return mask, tuple(names)


def parse_rule_pack(
    data: Any,
    *,
    source: str,
    seen_ids: Optional[Set[str]] = None,
) -> Tuple[List[SignatureRule], List[str]]:
    """Validate and compile a single parsed rule pack JSON object.

    Returns ``(rules, errors)``.
    """
    errors: List[str] = []
    compiled_rules: List[SignatureRule] = []
    if seen_ids is None:
        seen_ids = set()

    if not isinstance(data, dict):
        return [], [f"{source}: top-level JSON value must be an object"]

    pack_name = data.get("pack")
    if not isinstance(pack_name, str) or not pack_name.strip():
        errors.append(f"{source}: missing non-empty string field 'pack'")
        pack_name = Path(source).stem

    raw_rules = data.get("rules")
    if not isinstance(raw_rules, list) or not raw_rules:
        errors.append(f"{source}: 'rules' must be a non-empty list")
        return [], errors

    required_str_fields = ("id", "title", "severity", "category", "pattern", "description", "remediation")
    for idx, entry in enumerate(raw_rules):
        ctx = f"{source}:rules[{idx}]"
        if not isinstance(entry, dict):
            errors.append(f"{ctx}: rule entry must be a JSON object")
            continue

        missing = [k for k in required_str_fields if not isinstance(entry.get(k), str) or not entry[k].strip()]
        if missing:
            errors.append(f"{ctx}: missing required string field(s): {', '.join(missing)}")
            continue

        rule_id = entry["id"].strip()
        ctx = f"{source}:{rule_id}"
        if not re.match(r"^[A-Z][A-Z0-9_-]{1,24}$", rule_id):
            errors.append(f"{ctx}: rule id must match ^[A-Z][A-Z0-9_-]{{1,24}}$")
        if rule_id in seen_ids:
            errors.append(f"{ctx}: duplicate rule id '{rule_id}'")
            continue

        severity = entry["severity"].strip().lower()
        if severity not in VALID_SEVERITIES:
            errors.append(f"{ctx}: invalid severity {severity!r} (allowed: {', '.join(VALID_SEVERITIES)})")
            continue

        confidence = str(entry.get("confidence", "high")).strip().lower()
        if confidence not in VALID_CONFIDENCE:
            errors.append(f"{ctx}: invalid confidence {confidence!r} (allowed: high, medium, low)")
            continue

        targets = entry.get("targets")
        if not isinstance(targets, list) or not targets or not all(isinstance(t, str) for t in targets):
            errors.append(f"{ctx}: 'targets' must be a non-empty list of strings")
            continue
        unknown_targets = [t for t in targets if t not in VALID_TARGETS]
        if unknown_targets:
            errors.append(
                f"{ctx}: unknown target(s) {', '.join(unknown_targets)} "
                f"(allowed: {', '.join(sorted(VALID_TARGETS))})"
            )
            continue

        try:
            flag_mask, flag_names = _compile_flags(entry.get("flags"), ctx)
        except RuleValidationError as exc:
            errors.append(str(exc))
            continue

        pattern_str = entry["pattern"]
        try:
            compiled = re.compile(pattern_str, flag_mask)
        except re.error as exc:
            errors.append(f"{ctx}: invalid regex in 'pattern': {exc}")
            continue

        exclude_pattern = entry.get("exclude_pattern")
        exclude_compiled: Optional[Pattern[str]] = None
        if exclude_pattern is not None:
            if not isinstance(exclude_pattern, str) or not exclude_pattern:
                errors.append(f"{ctx}: 'exclude_pattern' must be a non-empty string if set")
                continue
            try:
                exclude_compiled = re.compile(exclude_pattern, flag_mask)
            except re.error as exc:
                errors.append(f"{ctx}: invalid regex in 'exclude_pattern': {exc}")
                continue

        refs_raw = entry.get("references", [])
        if not isinstance(refs_raw, list) or not all(isinstance(r, str) for r in refs_raw):
            errors.append(f"{ctx}: 'references' must be a list of URL strings")
            continue

        cwe = entry.get("cwe")
        if cwe is not None and not isinstance(cwe, str):
            errors.append(f"{ctx}: 'cwe' must be a string if set")
            continue

        redact = bool(entry.get("redact", False))
        seen_ids.add(rule_id)
        compiled_rules.append(
            SignatureRule(
                id=rule_id,
                pack=pack_name.strip(),
                title=entry["title"].strip(),
                severity=severity,
                category=entry["category"].strip(),
                targets=tuple(targets),
                pattern=pattern_str,
                compiled=compiled,
                description=entry["description"].strip(),
                remediation=entry["remediation"].strip(),
                confidence=confidence,
                cwe=cwe.strip() if isinstance(cwe, str) and cwe.strip() else None,
                references=tuple(refs_raw),
                flags=flag_names,
                redact=redact,
                exclude_pattern=exclude_pattern,
                exclude_compiled=exclude_compiled,
                source=source,
            )
        )

    return compiled_rules, errors


def _iter_json_files(path: Path) -> List[Path]:
    if path.is_file():
        return [path]
    if path.is_dir():
        return sorted(p for p in path.glob("*.json") if p.is_file())
    raise FileNotFoundError(f"Rules path does not exist: {path}")


def _load_embedded_fallback(seen_ids: Set[str]) -> Tuple[List[SignatureRule], List[str]]:
    from ._fallback_rules import EMBEDDED_RULE_PACKS

    rules: List[SignatureRule] = []
    sources: List[str] = []
    for pack_file, pack_data in sorted(EMBEDDED_RULE_PACKS.items()):
        source = f"embedded:{pack_file}"
        pack_rules, errors = parse_rule_pack(pack_data, source=source, seen_ids=seen_ids)
        if errors:
            raise RuleValidationError("\n".join(errors))
        rules.extend(pack_rules)
        sources.append(source)
    return rules, sources


def load_rules(
    extra_paths: Optional[Sequence[str]] = None,
    *,
    include_builtin: bool = True,
) -> RuleSet:
    """Load built-in signature packs plus optional custom rule files or directories."""
    all_rules: List[SignatureRule] = []
    sources: List[str] = []
    seen_ids: Set[str] = set()
    all_errors: List[str] = []

    if include_builtin:
        builtin_dir = find_builtin_rules_dir()
        if builtin_dir is not None:
            for json_path in _iter_json_files(builtin_dir):
                try:
                    raw = json.loads(json_path.read_text(encoding="utf-8"))
                except (OSError, json.JSONDecodeError) as exc:
                    all_errors.append(f"{json_path}: failed to read JSON: {exc}")
                    continue
                pack_rules, errors = parse_rule_pack(raw, source=str(json_path), seen_ids=seen_ids)
                all_errors.extend(errors)
                all_rules.extend(pack_rules)
                sources.append(str(json_path))
        else:
            fb_rules, fb_sources = _load_embedded_fallback(seen_ids)
            all_rules.extend(fb_rules)
            sources.extend(fb_sources)

    for raw_extra in extra_paths or ():
        extra_path = Path(raw_extra).expanduser()
        files = _iter_json_files(extra_path)
        if not files:
            all_errors.append(f"{extra_path}: directory contains no *.json rule packs")
            continue
        for json_path in files:
            try:
                raw = json.loads(json_path.read_text(encoding="utf-8"))
            except (OSError, json.JSONDecodeError) as exc:
                all_errors.append(f"{json_path}: failed to read JSON: {exc}")
                continue
            pack_rules, errors = parse_rule_pack(raw, source=str(json_path), seen_ids=seen_ids)
            all_errors.extend(errors)
            all_rules.extend(pack_rules)
            sources.append(str(json_path))

    if all_errors:
        raise RuleValidationError("\n".join(all_errors))

    return RuleSet(rules=all_rules, sources=sources)


def validate_rule_paths(paths: Iterable[str]) -> Tuple[int, int, List[str]]:
    """Validate one or more rule files/directories. Returns ``(files_checked, rules_ok, errors)``."""
    seen_ids: Set[str] = set()
    files_checked = 0
    rules_ok = 0
    errors: List[str] = []

    for raw_path in paths:
        target = Path(raw_path).expanduser()
        try:
            files = _iter_json_files(target)
        except FileNotFoundError as exc:
            errors.append(str(exc))
            continue
        if not files:
            errors.append(f"{target}: no *.json rule packs found")
            continue
        for json_path in files:
            files_checked += 1
            try:
                raw = json.loads(json_path.read_text(encoding="utf-8"))
            except (OSError, json.JSONDecodeError) as exc:
                errors.append(f"{json_path}: invalid JSON: {exc}")
                continue
            pack_rules, pack_errors = parse_rule_pack(raw, source=str(json_path), seen_ids=seen_ids)
            rules_ok += len(pack_rules)
            errors.extend(pack_errors)

    return files_checked, rules_ok, errors
