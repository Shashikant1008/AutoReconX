import json
from rich.console import Console
from rich.table import Table
from datetime import datetime

console = Console()

def severity_color(severity: str) -> str:
    """Return color for severity levels."""
    severity = severity.lower()
    if "critical" in severity:
        return "bold red"
    elif "high" in severity:
        return "red"
    elif "medium" in severity:
        return "yellow"
    elif "low" in severity:
        return "green"
    else:
        return "cyan"

def generate(results, target):
    # Pretty CLI report
    table = Table(title=f"AutoReconX Report for {target}", header_style="bold magenta")
    table.add_column("Port", justify="right", style="cyan", width=8)
    table.add_column("Service", style="green")
    table.add_column("Version", style="yellow")
    table.add_column("CVEs", style="white", overflow="fold")

    for res in results:
        port = str(res.get("port", ""))
        service = res.get("name", "")
        version = res.get("version", "")
        cves = res.get("cves", [])

        if not cves:
            cve_display = "[green]None[/green]"
        else:
            cve_lines = []
            for cve in cves:
                cve_id = cve.get("id", "N/A")
                cvss = cve.get("cvss", "N/A")
                severity = cve.get("severity", "unknown")
                cve_lines.append(f"[{severity_color(severity)}]{cve_id} (CVSS {cvss}, {severity})[/]")
            cve_display = "\n".join(cve_lines)

        table.add_row(port, service, version, cve_display)

    console.print(table)

    # Save JSON report
    filename = f"report_{target}_{datetime.now().strftime('%Y%m%d_%H%M%S')}.json"
    with open(filename, "w") as f:
        json.dump(results, f, indent=4)

    console.print(f"[bold cyan][+][/bold cyan] Report saved as [bold yellow]{filename}[/bold yellow]\n")

