"""Forensic crash report generation in JSON and Markdown formats."""

import json
from pathlib import Path
from typing import List
from rich.console import Console
from rich.table import Table

from sentinelfuzz.models import Finding


def export_json(campaign_id: str, findings: List[Finding], output_path: Path) -> Path:
    """Export complete campaign findings to structured JSON report."""
    output_path = output_path.resolve()
    output_path.parent.mkdir(parents=True, exist_ok=True)

    report_data = {
        "schema_version": 1,
        "campaign_id": campaign_id,
        "total_findings": len(findings),
        "findings": [f.model_dump(mode="json") for f in findings],
    }

    with open(output_path, "w", encoding="utf-8") as f:
        json.dump(report_data, f, indent=2)

    return output_path


def export_markdown(campaign_id: str, findings: List[Finding], output_path: Path) -> Path:
    """Export forensic crash report to human-readable GitHub Flavored Markdown."""
    output_path = output_path.resolve()
    output_path.parent.mkdir(parents=True, exist_ok=True)

    lines: List[str] = [
        f"# SentinelFuzz Forensic Crash Report",
        f"",
        f"- **Campaign ID**: `{campaign_id}`",
        f"- **Total Unique Findings**: `{len(findings)}`",
        f"",
        f"## 1. Findings Summary Table",
        f"",
        f"| Finding ID | Target | Kind | Subtype | Severity | Repro Rate | Candidate CWEs |",
        f"|---|---|---|---|---|---|---|",
    ]

    for f in findings:
        cwes = ", ".join(f.taxonomy_candidates) if f.taxonomy_candidates else "N/A"
        repro_str = f"{f.repro_success}/{f.repro_attempts}"
        lines.append(
            f"| `{f.finding_id}` | `{f.target_id}` | `{f.kind.value}` | `{f.subtype}` | **{f.severity_hint.upper()}** | `{repro_str}` | {cwes} |"
        )

    lines.extend([
        f"",
        f"---",
        f"",
        f"## 2. Detailed Forensic Evidence",
        f"",
    ])

    for f in findings:
        lines.extend([
            f"### Finding `{f.finding_id}`: {f.subtype} ({f.kind.value})",
            f"",
            f"- **Target**: `{f.target_id}`",
            f"- **Fingerprint**: `{f.fingerprint_v1}`",
            f"- **Occurrences**: `{f.occurrences}`",
            f"- **Original Input Repro**: `{f.original_repro_success}/{f.original_repro_attempts}`",
            f"- **Minimized Input Repro**: `{f.minimized_repro_success}/{f.minimized_repro_attempts}`",
            f"- **Minimization Status**: `{f.minimization_status}`",
            f"- **Original Input SHA-256**: `{f.original_input_sha256}`",
            f"- **Minimized Input SHA-256**: `{f.minimized_input_sha256 or 'N/A'}`",
            f"- **Original PoC Path**: `{f.original_payload_path or 'N/A'}`",
            f"- **Minimized PoC Path**: `{f.minimized_payload_path or 'N/A'}`",
            f"",
            f"#### Reproduction Recipe",
            f"```json",
            json.dumps(f.repro_recipe, indent=2),
            f"```",
            f"",
            f"#### Raw Evidence Snippet",
            f"```text",
            f.raw_evidence.get("stderr_snippet", "") or "(No stderr captured)",
            f"```",
            f"",
            f"#### Limitations & Analysis Caveats",
        ])
        for lim in f.limitations:
            lines.append(f"- {lim}")
        lines.append("")

    with open(output_path, "w", encoding="utf-8") as f:
        f.write("\n".join(lines))

    return output_path


def console_summary(findings: List[Finding]) -> None:
    """Print clean summary table of findings to console using Rich."""
    console = Console()
    table = Table(title="SentinelFuzz Triaged Findings")
    table.add_column("ID", style="cyan", no_wrap=True)
    table.add_column("Target", style="magenta")
    table.add_column("Kind", style="white")
    table.add_column("Subtype", style="bold red")
    table.add_column("Repro", style="green")
    table.add_column("Occurrences", style="yellow")
    table.add_column("CWE Candidates", style="blue")

    for f in findings:
        cwes = ", ".join(f.taxonomy_candidates[:2]) if f.taxonomy_candidates else "-"
        table.add_row(
            f.finding_id,
            f.target_id,
            f.kind.value,
            f.subtype,
            f"{f.repro_success}/{f.repro_attempts}",
            str(f.occurrences),
            cwes,
        )

    console.print(table)
