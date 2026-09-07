"""Rich terminal renderer for scan results."""
from __future__ import annotations

from rich.console import Console
from rich.panel import Panel
from rich.table import Table
from rich.text import Text

from ..models import SEVERITY_ORDER, SEVERITY_STYLE, ScanResult, Severity

MAX_INFO_SHOWN = 30


def _score_style(score: int) -> str:
    if score >= 80:
        return "green"
    if score >= 50:
        return "yellow"
    return "red"


def render(result: ScanResult, min_severity: Severity = Severity.INFO,
           console: Console | None = None) -> None:
    console = console or Console()
    counts = result.counts()

    commit = (result.commit or "")[:12] if result.commit else "n/a"
    header = Text()
    header.append(f"{result.target}", style="bold")
    header.append(f"\ncommit {commit}")
    if result.branch:
        header.append(f"  ·  branch {result.branch}")
    header.append(f"  ·  {result.files_scanned} files  ·  {result.duration_s:.1f}s")
    console.print(Panel(
        Text(f"{result.score}/100", style=f"bold {_score_style(result.score)}", justify="center"),
        title="Warden score", subtitle=f"v{result.warden_version}", width=24,
    ))
    console.print(header)
    console.print()

    visible = [f for f in result.sorted_findings()
               if SEVERITY_ORDER[f.severity] <= SEVERITY_ORDER[min_severity]]
    if not visible:
        console.print(Panel("[green]No findings — ship it.[/green]", title="Findings"))
    else:
        table = Table(title=f"Findings ({len(visible)})", show_lines=False)
        table.add_column("Severity", style="bold", no_wrap=True)
        table.add_column("Location", overflow="fold")
        table.add_column("Issue", overflow="fold")
        info_shown = 0
        info_hidden = 0
        for finding in visible:
            if finding.severity is Severity.INFO:
                if info_shown >= MAX_INFO_SHOWN:
                    info_hidden += 1
                    continue
                info_shown += 1
            issue = Text(finding.title, style="bold")
            issue.append(f"  [{finding.check}]", style="dim")
            if finding.message and finding.message != finding.title:
                issue.append(f"\n{finding.message}")
            if finding.snippet:
                issue.append(f"\n{finding.snippet}", style="dim")
            table.add_row(
                Text(finding.severity.value.upper(),
                     style=SEVERITY_STYLE[finding.severity]),
                finding.location,
                issue,
            )
        console.print(table)
        if info_hidden:
            console.print(f"[dim]…and {info_hidden} more info-level findings "
                          f"(see the JSON report).[/dim]")
        console.print()

    if result.health:
        health_table = Table(title="Project health", show_lines=False)
        health_table.add_column("Check")
        health_table.add_column("Status", no_wrap=True)
        health_table.add_column("Detail", overflow="fold")
        for item in result.health:
            passed = bool(item.get("passed"))
            health_table.add_row(
                str(item.get("check", "?")),
                Text("pass", style="green") if passed else Text("fail", style="red"),
                str(item.get("detail", "")),
            )
        console.print(health_table)
        console.print()

    if result.dependencies:
        deps_table = Table(title="Detected dependency manifests", show_lines=False)
        deps_table.add_column("Manifest", overflow="fold")
        deps_table.add_column("Ecosystem")
        deps_table.add_column("Deps", justify="right")
        for entry in result.dependencies:
            deps_table.add_row(
                str(entry.get("manifest", "?")),
                str(entry.get("ecosystem", "?")),
                str(entry.get("dependencies", "?")),
            )
        console.print(deps_table)
        console.print()

    if result.errors:
        console.print("[red]Scanner errors:[/red]")
        for error in result.errors:
            console.print(f"  [red]•[/red] {error}")
        console.print()

    summary = "  ".join(f"{sev.value}: {counts[sev.value]}" for sev in Severity)
    suppressed = f"  ·  {result.suppressed} suppressed" if result.suppressed else ""
    console.print(f"[bold]Summary:[/bold] {summary}{suppressed}  ·  "
                  f"scanners: {', '.join(result.scanners_run)}")
