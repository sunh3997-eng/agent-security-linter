"""Report formatters: text (Rich), JSON, SARIF."""

import json
from dataclasses import asdict
from pathlib import Path

from rich.console import Console
from rich.panel import Panel
from rich.table import Table
from rich import box
from rich.text import Text

from aslint.rules.base import Finding, Severity


_SEVERITY_COLORS = {
    Severity.CRITICAL: "bold red",
    Severity.HIGH: "red",
    Severity.MEDIUM: "yellow",
    Severity.LOW: "cyan",
    Severity.INFO: "dim",
}

_SEVERITY_ICONS = {
    Severity.CRITICAL: "●",
    Severity.HIGH: "●",
    Severity.MEDIUM: "◆",
    Severity.LOW: "◇",
    Severity.INFO: "·",
}


def print_text_report(findings: list[Finding], console: Console | None = None) -> None:
    """Print a human-readable report using Rich."""
    con = console or Console()

    if not findings:
        con.print("\n[bold green]✓ No security issues found.[/bold green]\n")
        return

    # Group by file
    by_file: dict[str, list[Finding]] = {}
    for f in findings:
        by_file.setdefault(f.file, []).append(f)

    total = len(findings)
    severity_counts: dict[Severity, int] = {}
    for f in findings:
        severity_counts[f.severity] = severity_counts.get(f.severity, 0) + 1

    con.print()
    for filepath, file_findings in sorted(by_file.items()):
        con.print(f"[bold underline]{filepath}[/bold underline]")
        for finding in sorted(file_findings, key=lambda x: x.line):
            sev = finding.severity
            color = _SEVERITY_COLORS.get(sev, "white")
            icon = _SEVERITY_ICONS.get(sev, "●")
            sev_tag = f"[{color}]{icon} {sev.value.upper():8}[/{color}]"
            loc = f"[dim]{finding.line}:{finding.col}[/dim]"
            rule = f"[dim blue][{finding.rule_id}][/dim blue]"
            con.print(f"  {sev_tag} {loc}  {rule}")
            con.print(f"         {finding.message}")
            if finding.snippet:
                con.print(f"         [dim]→ {finding.snippet.strip()}[/dim]")
            con.print()
        con.print()

    # Summary table
    table = Table(box=box.SIMPLE_HEAD, show_header=True)
    table.add_column("Severity", style="bold")
    table.add_column("Count", justify="right")
    for sev in [Severity.CRITICAL, Severity.HIGH, Severity.MEDIUM, Severity.LOW, Severity.INFO]:
        count = severity_counts.get(sev, 0)
        if count:
            color = _SEVERITY_COLORS[sev]
            table.add_row(f"[{color}]{sev.value.capitalize()}[/{color}]", str(count))
    table.add_row("[bold]Total[/bold]", f"[bold]{total}[/bold]")
    con.print(table)
    con.print()


def format_json_report(findings: list[Finding]) -> str:
    """Return findings as a JSON string."""
    data = []
    for f in findings:
        data.append({
            "rule": f.rule_id,
            "severity": f.severity.value,
            "message": f.message,
            "file": f.file,
            "line": f.line,
            "col": f.col,
            "snippet": f.snippet,
        })
    return json.dumps({"findings": data, "total": len(data)}, indent=2)


def format_sarif_report(findings: list[Finding], tool_version: str = "0.1.0") -> str:
    """Return findings as a SARIF 2.1.0 JSON string."""
    rules_seen: dict[str, dict] = {}
    results = []

    for f in findings:
        if f.rule_id not in rules_seen:
            rules_seen[f.rule_id] = {
                "id": f.rule_id,
                "defaultConfiguration": {"level": _sarif_level(f.severity)},
            }
        results.append({
            "ruleId": f.rule_id,
            "level": _sarif_level(f.severity),
            "message": {"text": f.message},
            "locations": [{
                "physicalLocation": {
                    "artifactLocation": {"uri": f.file},
                    "region": {"startLine": f.line, "startColumn": f.col + 1},
                }
            }],
        })

    sarif = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {
                "driver": {
                    "name": "aslint",
                    "version": tool_version,
                    "rules": list(rules_seen.values()),
                }
            },
            "results": results,
        }],
    }
    return json.dumps(sarif, indent=2)


def _sarif_level(sev: Severity) -> str:
    return {
        Severity.CRITICAL: "error",
        Severity.HIGH: "error",
        Severity.MEDIUM: "warning",
        Severity.LOW: "note",
        Severity.INFO: "none",
    }.get(sev, "warning")
