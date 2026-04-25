"""CloudDrift — CLI"""
from __future__ import annotations
import json
import logging
import sys
from datetime import datetime
from pathlib import Path
import click
from rich.console import Console
from rich.table import Table
from rich.panel import Panel
from rich.syntax import Syntax
from clouddrift.engine import run_scan
from clouddrift.models import Severity, Provider

console = Console()

BANNER = """[bold yellow]
   ___  _                 _  ___        _  __ _
  / __|| | ___  _  _  __| ||   \  _ _ (_)/ _| |_
 | (__ | |/ _ \| || |/ _` || |) || '_|| |  _|  _|
  \___||_|\___/ \_,_|\__,_||___/ |_|  |_|_|  \__|
[/bold yellow]
[dim]  Cloud Misconfiguration Hunter — Find it. Fix it.[/dim]
"""


@click.group()
def cli():
    """CloudDrift — Cloud misconfiguration scanner with fix commands."""
    pass


@cli.command()
@click.option("--provider", "-p", required=True, type=click.Choice(["aws", "gcp", "azure"]))
@click.option("--services", "-s", default=None, help="Comma-separated services: s3,iam,ec2")
@click.option("--region", "-r", default="", help="AWS region (default: uses boto3 default)")
@click.option("--project", default="", help="GCP project ID")
@click.option("--output", "-o", default=None, help="Save JSON report to file")
@click.option("--ci", is_flag=True, help="CI mode — exit 1 if findings above severity threshold")
@click.option("--severity", default="critical", help="CI fail threshold (critical/high/medium/low)")
@click.option("--config", default="config.yaml")
@click.option("--quiet", is_flag=True)
@click.option("--verbose", "-v", is_flag=True)
def scan(provider, services, region, project, output, ci, severity, config, quiet, verbose):
    """Scan cloud infrastructure for misconfigurations."""
    logging.basicConfig(level=logging.DEBUG if verbose else logging.WARNING)

    if not quiet:
        console.print(BANNER)
        console.print(f"[bold]Provider:[/bold] [cyan]{provider.upper()}[/cyan]")
        if region:
            console.print(f"[bold]Region:[/bold] [cyan]{region}[/cyan]")
        console.print()

    cfg = {}
    service_list = [s.strip() for s in services.split(",")] if services else None

    report = run_scan(
        provider=provider,
        config=cfg,
        services=service_list,
        region=region,
        project_id=project,
    )

    if not quiet:
        _print_summary(report)

    if output:
        Path(output).write_text(report.to_json())
        console.print(f"\n[green]Report saved to {output}[/green]")

    if ci:
        sev_map = {
            "critical": [Severity.CRITICAL],
            "high": [Severity.CRITICAL, Severity.HIGH],
            "medium": [Severity.CRITICAL, Severity.HIGH, Severity.MEDIUM],
            "low": [Severity.CRITICAL, Severity.HIGH, Severity.MEDIUM, Severity.LOW],
        }
        threshold_sevs = sev_map.get(severity.lower(), [Severity.CRITICAL])
        failing = [f for f in report.all_findings() if f.severity in threshold_sevs]
        if failing:
            console.print(f"\n[red bold]CI FAILED: {len(failing)} findings at or above {severity.upper()} severity[/red bold]")
            sys.exit(1)


def _print_summary(report):
    color = {"CRITICAL": "red", "HIGH": "red", "MEDIUM": "yellow", "LOW": "cyan", "CLEAN": "green"}.get(report.risk_label, "white")

    crits = len(report.findings_by_severity(Severity.CRITICAL))
    highs = len(report.findings_by_severity(Severity.HIGH))
    meds = len(report.findings_by_severity(Severity.MEDIUM))
    lows = len(report.findings_by_severity(Severity.LOW))

    console.print(Panel(
        f"[bold {color}]Risk Score: {report.risk_score}/100 — {report.risk_label}[/bold {color}]\n"
        f"[dim]{report.total_resources_scanned} resources scanned across {len(report.scanner_results)} services[/dim]\n"
        f"Critical: [red]{crits}[/red]  High: [yellow]{highs}[/yellow]  Medium: [cyan]{meds}[/cyan]  Low: [dim]{lows}[/dim]",
        title="[bold]CloudDrift Scan Complete[/bold]"
    ))

    if report.all_findings():
        table = Table(show_header=True, header_style="bold")
        table.add_column("Severity", width=10)
        table.add_column("Service", width=8)
        table.add_column("Finding")
        table.add_column("Has Fix", width=8)

        for f in sorted(report.all_findings(), key=lambda x: ["critical","high","medium","low","info"].index(x.severity.value)):
            sev_color = {"critical": "red bold", "high": "red", "medium": "yellow", "low": "cyan"}.get(f.severity.value, "white")
            table.add_row(
                f"[{sev_color}]{f.severity.value.upper()}[/{sev_color}]",
                f.service.upper(),
                f.title[:70],
                "[green]Yes[/green]" if f.has_fix else "[red]No[/red]",
            )
        console.print(table)

        console.print("\n[bold]Fix Commands:[/bold]")
        for f in sorted(report.all_findings(), key=lambda x: ["critical","high","medium","low"].index(x.severity.value))[:5]:
            if f.fix_cli:
                console.print(f"\n[dim]# {f.title}[/dim]")
                console.print(Syntax(f.fix_cli, "bash", theme="monokai", line_numbers=False))


@cli.command(name="rules")
@click.argument("action", default="list")
def rules(action):
    """List available scanning rules."""
    table = Table(show_header=True, header_style="bold")
    table.add_column("Service")
    table.add_column("Check")
    table.add_column("Severity")
    table.add_column("Compliance")

    checks = [
        ("s3", "Public access block disabled", "CRITICAL", "CIS 2.1.5"),
        ("s3", "Encryption at rest disabled", "MEDIUM", "CIS 2.1.1"),
        ("s3", "Versioning disabled", "MEDIUM", "CIS 2.1.3"),
        ("s3", "Access logging disabled", "LOW", "CIS 2.1.4"),
        ("s3", "ACL grants public access", "CRITICAL", "CIS 2.1.5"),
        ("iam", "Root MFA disabled", "CRITICAL", "CIS 1.5"),
        ("iam", "Root access keys exist", "CRITICAL", "CIS 1.4"),
        ("iam", "Weak password policy", "MEDIUM", "CIS 1.8"),
        ("iam", "User MFA disabled", "HIGH", "CIS 1.10"),
        ("iam", "Access keys older than 90 days", "MEDIUM", "CIS 1.14"),
        ("ec2", "Security group open to internet", "CRITICAL", "CIS 5.2"),
        ("ec2", "SSH open to internet", "CRITICAL", "CIS 5.2"),
        ("ec2", "RDP open to internet", "CRITICAL", "CIS 5.2"),
        ("ec2", "Default VPC exists", "LOW", "CIS 5.3"),
    ]

    for service, check, sev, comp in checks:
        color = {"CRITICAL": "red bold", "HIGH": "red", "MEDIUM": "yellow", "LOW": "cyan"}.get(sev, "white")
        table.add_row(service.upper(), check, f"[{color}]{sev}[/{color}]", comp)

    console.print(table)
    console.print(f"\n[dim]Total: {len(checks)} checks across {len(set(c[0] for c in checks))} services[/dim]")


if __name__ == "__main__":
    cli()
