from __future__ import annotations

import json
import sys
from pathlib import Path

import click
from rich.console import Console
from rich.table import Table

from backendsentinel import __version__
from backendsentinel.report import render_html_report, render_markdown_report, render_sarif
from backendsentinel.scanner import scan_path
from backendsentinel.ui import run_dashboard

console = Console()


@click.group()
@click.version_option(__version__, prog_name="backendsentinel")
def main() -> None:
    """Architecture-aware security investigator for backend applications."""


@main.command("scan")
@click.argument("path", type=click.Path(exists=True, file_okay=False, path_type=Path))
@click.option("--investigate", is_flag=True, help="Run AI investigation (requires OPENAI_API_KEY).")
@click.option("--model", default=None, help="OpenAI model override.")
@click.option(
    "--format",
    "fmt",
    type=click.Choice(["table", "json", "markdown", "html", "sarif"]),
    default="table",
)
@click.option("-o", "--output", type=click.Path(path_type=Path), help="Write report to file.")
def scan_cmd(path: Path, investigate: bool, model: str | None, fmt: str, output: Path | None) -> None:
    """Scan a repository: index architecture and report vulnerabilities."""
    try:
        result = scan_path(path, investigate=investigate, ai_model=model)
    except FileNotFoundError as exc:
        console.print(f"[red]{exc}[/red]")
        sys.exit(2)

    if fmt == "json":
        payload = result.model_dump(mode="json")
        text = json.dumps(payload, indent=2)
    elif fmt == "markdown":
        text = render_markdown_report(result)
    elif fmt == "html":
        text = render_html_report(result)
    elif fmt == "sarif":
        text = render_sarif(result)
    else:
        _print_table(result)
        if result.ai_investigation:
            console.print("\n[bold]AI investigation[/bold]\n")
            console.print(result.ai_investigation)
        return

    if output:
        output.write_text(text, encoding="utf-8")
        console.print(f"[green]Wrote {output}[/green]")
    else:
        console.print(text)


@main.command("ui")
@click.option("--host", default="127.0.0.1", show_default=True)
@click.option("--port", default=8787, show_default=True, type=int)
@click.option("--path", "scan_path", type=click.Path(path_type=Path), default=None, help="Default repo to scan.")
@click.option("--no-browser", is_flag=True, help="Do not open a browser tab.")
def ui_cmd(host: str, port: int, scan_path: Path | None, no_browser: bool) -> None:
    """Start local web dashboard to run scans and view results."""
    run_dashboard(host, port, default_path=scan_path, open_browser=not no_browser)


@main.command("architecture")
@click.argument("path", type=click.Path(exists=True, file_okay=False, path_type=Path))
def architecture_cmd(path: Path) -> None:
    """Print discovered API routes and middleware (no vulnerability rules)."""
    from backendsentinel.discovery import discover_repository
    from backendsentinel.extractors import enrich_architecture

    arch = enrich_architecture(discover_repository(path))
    table = Table(title="Indexed routes")
    table.add_column("Method")
    table.add_column("Path")
    table.add_column("Auth")
    table.add_column("Location")
    for route in arch.routes:
        auth = (
            "yes" if route.authenticated else "no" if route.authenticated is False else "?"
        )
        table.add_row(
            route.method,
            route.path,
            auth,
            f"{route.location.path}:{route.location.line_start}",
        )
    console.print(table)
    console.print(f"Frameworks: {', '.join(arch.frameworks) or 'unknown'}")


def _print_table(result) -> None:
    arch = result.architecture
    console.print(
        f"[bold]BackendSentinel[/bold] — {len(result.findings)} findings, "
        f"{len(arch.routes)} routes, frameworks: {', '.join(arch.frameworks) or 'unknown'}"
    )
    table = Table()
    table.add_column("ID")
    table.add_column("Severity")
    table.add_column("Category")
    table.add_column("Title")
    for f in result.findings:
        table.add_row(f.id, f.severity, f.category, f.title[:72])
    console.print(table)


if __name__ == "__main__":
    main()