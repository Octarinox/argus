import sys
from rich.console import Console
from rich.table import Table
from rich.panel import Panel
from rich.text import Text
from rich import box
from argus.core.models import ScanResult, Severity

if sys.platform == "win32":
    import io
    sys.stdout = io.TextIOWrapper(sys.stdout.buffer, encoding="utf-8", errors="replace")
    sys.stderr = io.TextIOWrapper(sys.stderr.buffer, encoding="utf-8", errors="replace")

console = Console(force_terminal=True, highlight=False)

SEVERITY_COLORS = {
    Severity.CRITICAL: "bold red",
    Severity.HIGH:     "red",
    Severity.MEDIUM:   "yellow",
    Severity.LOW:      "cyan",
    Severity.INFO:     "dim white",
}

def print_banner() -> None:
    console.print()
    console.print("  [bold #9B59B6]+-----------------------------------------+[/bold #9B59B6]")
    console.print("  [bold #9B59B6]|[/bold #9B59B6]   [bold #BDC3E6]A  R  G  U  S[/bold #BDC3E6]                       [bold #9B59B6]|[/bold #9B59B6]")
    console.print("  [bold #9B59B6]|[/bold #9B59B6]   [dim #9B59B6]Open Source Security Platform[/dim #9B59B6]          [bold #9B59B6]|[/bold #9B59B6]")
    console.print("  [bold #9B59B6]|[/bold #9B59B6]   [dim]v1.2.0 - MIT License - (c) 2026 Octarinox[/dim]  [bold #9B59B6]|[/bold #9B59B6]")
    console.print("  [bold #9B59B6]+-----------------------------------------+[/bold #9B59B6]")
    console.print()

def print_findings(result: ScanResult) -> None:
    if not result.findings:
        console.print("[green]No findings[/green]")
        return

    table = Table(
        title=f"[bold #9B59B6]Findings -- {result.target}[/bold #9B59B6]",
        box=box.SIMPLE_HEAVY,
        show_lines=True,
        header_style="bold #9B59B6",
        border_style="#4A235A",
    )
    table.add_column("Severity", width=10)
    table.add_column("Module",   width=14)
    table.add_column("Title",    width=40)
    table.add_column("CVE",      width=16)

    for f in sorted(result.findings, key=lambda x: list(Severity).index(x.severity)):
        color = SEVERITY_COLORS[f.severity]
        table.add_row(
            Text(f.severity.value.upper(), style=color),
            f"[dim]{f.module}[/dim]",
            f.title,
            f.cve or "-",
        )
    console.print(table)

def print_summary(result: ScanResult) -> None:
    s = result.summary()
    lines = [
        f"[bold]Target[/bold]          {s['target']}",
        f"[bold]Total findings[/bold]  {s['total']}",
        "",
    ]
    for sev, count in s["by_severity"].items():
        if count:
            color = SEVERITY_COLORS.get(Severity(sev), "white")
            bar = "#" * min(count * 2, 30)
            lines.append(f"  [{color}]{sev.upper():<10}[/{color}]  {bar}  {count}")

    console.print(Panel(
        "\n".join(lines),
        title="[bold #9B59B6]  Argus Summary  [/bold #9B59B6]",
        border_style="#9B59B6",
        padding=(1, 2),
    ))
