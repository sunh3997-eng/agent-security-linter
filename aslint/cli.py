"""CLI entry point for aslint."""

import sys
import click
from pathlib import Path

from aslint import __version__
from aslint.scanner import scan_path
from aslint.report import print_text_report, format_json_report
from aslint.rules.base import Severity


@click.group()
@click.version_option(__version__, prog_name="aslint")
def cli() -> None:
    """Agent Security Linter — static analysis for AI Agent code."""


@cli.command()
@click.argument("path", type=click.Path(exists=True, path_type=Path))
@click.option(
    "--format", "output_format",
    type=click.Choice(["text", "json"]),
    default="text",
    show_default=True,
    help="Output format.",
)
@click.option(
    "--rules",
    "rule_ids",
    default=None,
    metavar="RULE1,RULE2",
    help="Comma-separated rule IDs to run (default: all).",
)
@click.option(
    "--exclude",
    multiple=True,
    metavar="PATTERN",
    help="Path pattern to exclude (repeatable).",
)
def scan(
    path: Path,
    output_format: str,
    rule_ids: str | None,
    exclude: tuple[str, ...],
) -> None:
    """Scan PATH for AI Agent security issues."""
    selected = [r.strip() for r in rule_ids.split(",")] if rule_ids else None
    findings = scan_path(path, rule_ids=selected, exclude=list(exclude) or None)

    if output_format == "json":
        click.echo(format_json_report(findings))
    else:
        print_text_report(findings)

    if any(f.severity in (Severity.CRITICAL, Severity.HIGH) for f in findings):
        sys.exit(1)


def main() -> None:
    cli()
