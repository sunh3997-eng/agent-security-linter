"""Main scanner: parses files and dispatches to rules."""

import ast
from pathlib import Path

from aslint.rules.base import Finding
from aslint.rules import RULE_REGISTRY, ALL_RULES


_SUPPORTED_EXTENSIONS = {".py"}


def scan_file(
    path: Path,
    rule_ids: list[str] | None = None,
) -> list[Finding]:
    """Parse a single Python file and run all (or selected) rules against it."""
    if path.suffix not in _SUPPORTED_EXTENSIONS:
        return []

    try:
        source = path.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError):
        return []

    try:
        tree = ast.parse(source, filename=str(path))
    except SyntaxError:
        return []

    rules_to_run = _select_rules(rule_ids)
    findings: list[Finding] = []
    for rule_cls in rules_to_run:
        rule = rule_cls()
        for finding in rule.analyze(tree, source):
            finding.file = str(path)
            findings.append(finding)

    return findings


def scan_path(
    target: Path,
    rule_ids: list[str] | None = None,
    exclude: list[str] | None = None,
) -> list[Finding]:
    """Recursively scan a file or directory."""
    exclude_patterns = set(exclude or [])
    findings: list[Finding] = []

    paths: list[Path] = []
    if target.is_file():
        paths = [target]
    elif target.is_dir():
        paths = sorted(target.rglob("*.py"))
    else:
        return findings

    for path in paths:
        if any(pat in str(path) for pat in exclude_patterns):
            continue
        findings.extend(scan_file(path, rule_ids))

    return findings


def _select_rules(rule_ids: list[str] | None) -> list[type]:
    if not rule_ids:
        return ALL_RULES
    selected = []
    for rid in rule_ids:
        if rid in RULE_REGISTRY:
            selected.append(RULE_REGISTRY[rid])
    return selected if selected else ALL_RULES
