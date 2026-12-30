"""Command-line interface for SentinelFuzz."""

import json
from pathlib import Path
from typing import Optional
import typer
from rich.console import Console
from rich.table import Table

from sentinelfuzz.models import ScanStatus
from sentinelfuzz.scanner import scan_targets

app = typer.Typer(
    name="sentinelfuzz",
    help="SentinelFuzz: Pluggable Dynamic Software Fuzzing, Crash Forensic and Reproduction Platform",
    no_args_is_help=True,
)
console = Console()


@app.command("scan")
def scan_command(
    target_path: Path = typer.Argument(..., help="Path to software target directory to scan"),
    as_json: bool = typer.Option(False, "--json", help="Output results in JSON format"),
) -> None:
    """Scan target directory and discover fuzzable software components without execution."""
    candidates = scan_targets(target_path)

    if as_json:
        data = [c.model_dump(mode="json") for c in candidates]
        console.print_json(json.dumps(data, indent=2))
        return

    table = Table(title=f"SentinelFuzz Target Discovery: {target_path}")
    table.add_column("Target ID", style="cyan", no_wrap=True)
    table.add_column("Kind", style="magenta")
    table.add_column("Status", style="bold")
    table.add_column("Reason / Diagnostics", style="white")

    status_styles = {
        ScanStatus.FOUND: "green",
        ScanStatus.NEEDS_CONFIG: "yellow",
        ScanStatus.UNSUPPORTED: "blue",
        ScanStatus.ERROR: "red",
    }

    for c in candidates:
        color = status_styles.get(c.status, "white")
        diag_str = c.reason
        if c.diagnostics:
            diag_str += f" ({'; '.join(c.diagnostics)})"
        table.add_row(
            c.target_id,
            c.kind.value if hasattr(c.kind, "value") else str(c.kind),
            f"[{color}]{c.status.value}[/{color}]",
            diag_str,
        )

    console.print(table)

    found_count = sum(1 for c in candidates if c.status == ScanStatus.FOUND)
    console.print(f"\n[bold]Summary:[/bold] Discovered {len(candidates)} candidates ({found_count} ready to fuzz).")


@app.command("run")
def run_command(
    target_path: Path = typer.Argument(..., help="Path to software target directory"),
    target_id: Optional[str] = typer.Option(None, "--target", help="Specific target ID to run"),
    run_all: bool = typer.Option(False, "--all", help="Run all discovered targets"),
    seed: int = typer.Option(42, "--seed", help="Random seed for deterministic reproduction"),
    budget_sec: int = typer.Option(60, "--budget", help="Time budget in seconds"),
    max_cases: int = typer.Option(1000, "--max-cases", help="Maximum test cases to execute"),
) -> None:
    """Execute dynamic fuzzing campaign against targets."""
    from sentinelfuzz.scheduler import CampaignScheduler

    candidates = scan_targets(target_path)
    ready = [c for c in candidates if c.status == ScanStatus.FOUND and c.spec is not None]

    if not ready:
        console.print("[red]No executable targets ready for fuzzing in the specified directory.[/red]")
        raise typer.Exit(code=1)

    selected_specs = []
    if target_id:
        matched = [c.spec for c in ready if c.target_id == target_id]
        if not matched:
            console.print(f"[red]Target ID '{target_id}' not found among ready targets: {[c.target_id for c in ready]}[/red]")
            raise typer.Exit(code=1)
        selected_specs = matched
    elif run_all or len(ready) == 1:
        selected_specs = [c.spec for c in ready]
    else:
        console.print("[yellow]Multiple ready targets discovered. Please specify --target ID or --all:[/yellow]")
        for c in ready:
            console.print(f"  - [cyan]{c.target_id}[/cyan] ({c.kind.value})")
        raise typer.Exit(code=1)

    console.print(f"[bold green]Starting SentinelFuzz campaign...[/bold green]")
    console.print(f"Targets: {[s.target_id for s in selected_specs]} | Budget: {budget_sec}s | Max Cases: {max_cases} | Seed: {seed}\n")

    scheduler = CampaignScheduler(
        targets=selected_specs,
        seed=seed,
        budget_sec=budget_sec,
        max_cases=max_cases,
    )

    state = scheduler.run()

    table = Table(title=f"Campaign Summary: {state.campaign_id}")
    table.add_column("Metric", style="cyan")
    table.add_column("Value", style="bold green")
    table.add_row("Status", state.status)
    table.add_row("Total Test Cases", str(state.total_cases))
    table.add_row("Executions / Sec", f"{state.exec_per_sec:.1f}")
    table.add_row("Timeouts Encountered", str(state.timeouts))

    console.print(table)


@app.command("replay")
def replay_command(
    finding_id: str = typer.Argument(..., help="ID of finding to replay"),
    data_dir: Path = typer.Option(Path("artifacts"), "--data-dir", help="Artifacts directory containing database"),
    attempts: int = typer.Option(3, "--attempts", help="Number of replay verification executions"),
) -> None:
    """Replay finding with recorded PoC input and verify stability."""
    from sentinelfuzz.models import Finding, InputMode, TargetKind, TargetSpec
    from sentinelfuzz.registry import get_registry
    from sentinelfuzz.replay import replay_finding
    from sentinelfuzz.storage import SqliteWriter

    db_path = data_dir / "sentinelfuzz.sqlite3"
    if not db_path.exists():
        console.print(f"[red]Database file not found at: {db_path}[/red]")
        raise typer.Exit(code=1)

    import sqlite3
    with sqlite3.connect(db_path) as conn:
        cursor = conn.execute("SELECT json_data FROM findings WHERE finding_id = ?", (finding_id,))
        row = cursor.fetchone()
        if not row:
            console.print(f"[red]Finding with ID '{finding_id}' not found in database.[/red]")
            raise typer.Exit(code=1)
        finding = Finding.model_validate(json.loads(row[0]))

    poc_path_str = finding.minimized_payload_path or finding.original_payload_path
    if not poc_path_str or not Path(poc_path_str).exists():
        console.print(f"[red]PoC artifact file not found on disk: {poc_path_str}[/red]")
        raise typer.Exit(code=1)

    payload = Path(poc_path_str).read_bytes()
    recipe = finding.repro_recipe
    entrypoint = Path(recipe.get("entrypoint", ""))
    root = Path(recipe.get("cwd", "."))

    from sentinelfuzz.config import LimitsConfig
    limits_data = recipe.get("limits", {})
    limits = LimitsConfig(**limits_data) if limits_data else LimitsConfig()
    env_allowlist = recipe.get("env_allowlist", [])
    platforms = recipe.get("platforms", ["linux", "windows", "darwin"])
    kind_str = recipe.get("kind")
    if kind_str:
        kind = TargetKind(kind_str)
    else:
        kind = TargetKind.PYTHON_CLI if entrypoint.suffix == ".py" else TargetKind.NATIVE_CLI

    spec = TargetSpec(
        target_id=finding.target_id,
        kind=kind,
        root=Path(recipe.get("root", root)),
        entrypoint=entrypoint,
        argv_template=recipe.get("argv_template", ["{entrypoint}"]),
        input_mode=InputMode(recipe.get("input_mode", "stdin")),
        cwd=Path(recipe.get("cwd", str(root))),
        limits=limits,
        env_allowlist=env_allowlist,
        platforms=platforms,
    )

    registry = get_registry()
    adapter = registry.get(spec.kind)
    if not adapter:
        console.print(f"[red]No adapter registered for target kind {spec.kind}[/red]")
        raise typer.Exit(code=1)

    console.print(f"[bold cyan]Replaying finding {finding_id} ({finding.subtype}) for {attempts} attempts...[/bold cyan]")
    success, att, is_stable = replay_finding(finding, spec, adapter, payload, attempts=attempts)

    status_str = "[bold green]STABLE (3/3)[/bold green]" if is_stable else f"[bold yellow]FLAKY ({success}/{att})[/bold yellow]"
    console.print(f"Replay result: {status_str} reproduced original failure signature.")


@app.command("report")
def report_command(
    campaign_id: str = typer.Argument(..., help="Campaign ID to generate report for"),
    format: str = typer.Option("json,md", "--format", help="Export formats comma separated (json,md)"),
    data_dir: Path = typer.Option(Path("artifacts"), "--data-dir", help="Directory containing database"),
    output_dir: Path = typer.Option(Path("artifacts"), "--output-dir", help="Output directory for generated reports"),
) -> None:
    """Export forensic crash report for a campaign."""
    from sentinelfuzz.reporter import console_summary, export_json, export_markdown
    from sentinelfuzz.storage import SqliteWriter

    db_path = data_dir / "sentinelfuzz.sqlite3"
    if not db_path.exists():
        console.print(f"[red]Database not found at: {db_path}[/red]")
        raise typer.Exit(code=1)

    writer = SqliteWriter(db_path)
    findings = writer.get_findings_for_campaign(campaign_id)

    if not findings:
        console.print(f"[yellow]No findings recorded for campaign: {campaign_id}[/yellow]")
        return

    console_summary(findings)

    formats = [f.strip().lower() for f in format.split(",")]
    if "json" in formats:
        json_file = output_dir / f"report_{campaign_id}.json"
        export_json(campaign_id, findings, json_file)
        console.print(f"[green]Exported JSON report to:[/green] {json_file}")

    if "md" in formats:
        md_file = output_dir / f"report_{campaign_id}.md"
        export_markdown(campaign_id, findings, md_file)
        console.print(f"[green]Exported Markdown report to:[/green] {md_file}")


@app.command("serve")
def serve_command(
    host: str = typer.Option("127.0.0.1", "--host", help="Host interface to bind"),
    port: int = typer.Option(8000, "--port", help="Port to bind"),
    open_browser: bool = typer.Option(False, "--open", help="Open web browser after server starts"),
    allow_remote: bool = typer.Option(False, "--allow-remote", help="Explicitly allow binding to external/non-loopback network interfaces"),
) -> None:
    """Start local web dashboard server."""
    import subprocess
    import sys
    import uvicorn
    from sentinelfuzz.web.app import app as web_app

    if host not in ("127.0.0.1", "localhost", "::1") and not allow_remote:
        console.print(f"[bold red][SECURITY ERROR][/bold red] Binding to non-loopback interface '{host}' without authentication is prohibited to prevent remote compromise. Pass --allow-remote to explicitly override.")
        raise typer.Exit(code=1)

    url = f"http://{host}:{port}"
    if host not in ("127.0.0.1", "localhost", "::1"):
        console.print(f"[bold yellow][SECURITY WARNING][/bold yellow] Binding to non-loopback interface '{host}'. Ensure proper firewall isolation.")
    console.print(f"[bold green]Starting SentinelFuzz Web Dashboard on {url}...[/bold green]")

    if open_browser:
        if sys.platform == "win32":
            cmd = f"powershell.exe -NoProfile -Command \"Invoke-CimMethod -ClassName Win32_Process -MethodName Create -Arguments @{{CommandLine = 'cmd.exe /c start {url}'}}\""
            subprocess.Popen(cmd, shell=True)
        else:
            import webbrowser
            webbrowser.open(url)

    uvicorn.run(web_app, host=host, port=port, log_level="info")


if __name__ == "__main__":
    app()
