"""Warden command-line interface."""
from __future__ import annotations

from pathlib import Path
from typing import List, Optional

import typer
from rich.console import Console
from rich.table import Table

from ._version import __version__
from .models import Severity
from .reporters import json_report, markdown, terminal
from .scanner import run_scan
from .scanners import SCANNERS

app = typer.Typer(
    name="warden",
    help="Warden — universal scanner for any GitHub project.",
    add_completion=False,
    no_args_is_help=True,
)


def _version_callback(value: bool) -> None:
    if value:
        typer.echo(f"warden {__version__}")
        raise typer.Exit()


@app.callback()
def _main(
    version: bool = typer.Option(
        False, "--version", "-V", callback=_version_callback, is_eager=True,
        help="Show the Warden version and exit.",
    ),
) -> None:
    pass


def _split_list(value: Optional[str]) -> Optional[List[str]]:
    if value is None:
        return None
    return [item.strip().lower() for item in value.split(",") if item.strip()]


@app.command(name="scan")
def scan(
    target: str = typer.Argument(
        ..., help="GitHub repo (URL, SSH or owner/repo), any git URL, or a local path."),
    output_format: str = typer.Option(
        "terminal", "--format", "-f",
        help="Output format: terminal, json, markdown or all."),
    output: Optional[Path] = typer.Option(
        None, "--output", "-o",
        help="Report file (default: warden-report.<ext>). Use '-' for stdout."),
    branch: Optional[str] = typer.Option(
        None, "--branch", "-b", help="Branch to clone (remote targets only)."),
    depth: int = typer.Option(
        50, "--depth", help="Clone depth for remote targets (0 = full clone)."),
    scanners: Optional[str] = typer.Option(
        None, "--scanners", "-s", help="Comma-separated scanners to run (default: all)."),
    skip: Optional[str] = typer.Option(
        None, "--skip", help="Comma-separated scanners to skip."),
    exclude: List[str] = typer.Option(
        [], "--exclude", "-x", help="Glob of paths to exclude (repeatable)."),
    max_file_mb: float = typer.Option(
        2.0, "--max-file-mb", help="Skip content scans for files larger than this."),
    large_file_mb: float = typer.Option(
        5.0, "--large-file-mb", help="Flag files larger than this as 'large'."),
    fail_on: str = typer.Option(
        "never", "--fail-on",
        help="Exit 1 if findings at/above this severity exist (or 'never')."),
    min_severity: str = typer.Option(
        "info", "--min-severity", help="Lowest severity shown in terminal output."),
    keep_clone: bool = typer.Option(
        False, "--keep", help="Keep the cloned repo temp dir (remote targets)."),
) -> None:
    """Scan a GitHub project (or local directory) and report the findings."""
    fmt = output_format.strip().lower()
    if fmt == "md":
        fmt = "markdown"
    if fmt not in ("terminal", "json", "markdown", "all"):
        typer.echo(f"error: unknown --format {output_format!r} "
                   f"(choose terminal|json|markdown|all)", err=True)
        raise typer.Exit(2)
    try:
        min_sev = Severity.from_string(min_severity)
    except ValueError as exc:
        typer.echo(f"error: {exc}", err=True)
        raise typer.Exit(2)
    fail_threshold: Severity | None = None
    if fail_on.strip().lower() != "never":
        try:
            fail_threshold = Severity.from_string(fail_on)
        except ValueError as exc:
            typer.echo(f"error: invalid --fail-on: {exc}", err=True)
            raise typer.Exit(2)

    try:
        result = run_scan(
            target,
            scanners=_split_list(scanners),
            skip=_split_list(skip),
            exclude=list(exclude),
            max_file_mb=max_file_mb,
            large_file_mb=large_file_mb,
            branch=branch,
            depth=depth,
            keep_clone=keep_clone,
        )
    except (FileNotFoundError, ValueError, RuntimeError) as exc:
        typer.echo(f"error: {exc}", err=True)
        raise typer.Exit(2)

    wrote: list[str] = []
    if fmt in ("terminal", "all"):
        terminal.render(result, min_severity=min_sev)
    if fmt in ("json", "all"):
        payload = json_report.render(result)
        dest = _resolve_output(output, "warden-report.json", fmt)
        wrote.append(_write_report(payload, dest, "JSON"))
    if fmt in ("markdown", "all"):
        payload = markdown.render(result)
        dest = _resolve_output(output, "warden-report.md", fmt)
        wrote.append(_write_report(payload, dest, "Markdown"))
    for line in wrote:
        typer.echo(line)

    if fail_threshold is not None and result.meets_threshold(fail_threshold):
        from .models import SEVERITY_ORDER

        limit = SEVERITY_ORDER[fail_threshold]
        n = sum(1 for f in result.findings if SEVERITY_ORDER[f.severity] <= limit)
        typer.echo(f"failing: {n} finding(s) at/above {fail_threshold.value} (--fail-on)",
                   err=True)
        raise typer.Exit(1)


def _resolve_output(output: Optional[Path], default_name: str, fmt: str) -> Path | str:
    if output is not None:
        if str(output) == "-":
            return "-"
        if output.is_dir():
            return output / default_name
        if fmt == "all" and output.suffix == "":
            return output / default_name
        return output
    return Path(default_name)


def _write_report(payload: str, dest: Path | str, kind: str) -> str:
    if dest == "-":
        typer.echo(payload, nl=False)
        return ""
    path = Path(dest)
    if path.parent != Path("."):
        path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(payload)
    return f"{kind} report written to {path}"


@app.command(name="scanners")
def list_scanners() -> None:
    """List the available scanners."""
    console = Console()
    table = Table(title="Warden scanners")
    table.add_column("Name", style="bold")
    table.add_column("Description")
    for name, module in SCANNERS.items():
        table.add_row(name, module.DESCRIPTION)
    console.print(table)


@app.command(name="version")
def show_version() -> None:
    """Show the Warden version."""
    typer.echo(f"warden {__version__}")
