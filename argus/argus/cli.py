from __future__ import annotations
import asyncio
import json
import os
import sys

import click
from rich.console import Console
from rich.progress import Progress, SpinnerColumn, TextColumn

from argus.core.models import ArgusConfig, ScanResult, ScanStatus
from argus.utils.console import print_banner, print_findings, print_summary

console = Console()

def _run_async(coro):
    return asyncio.run(coro)

@click.group()
@click.version_option("1.0.0", prog_name="argus")
def cli():
    print_banner()

@cli.command()
@click.option("--target", "-t", required=True, help="Target domain or URL")
@click.option("--modules", "-m", default="recon,web,network",
              help="Modules: recon,web,network,ai,qa")
@click.option("--output", "-o", default="./argus_output")
@click.option("--format", "-f", "fmt", default="pdf",
              type=click.Choice(["pdf", "docx", "json"]))
@click.option("--report/--no-report", default=True)
@click.option("--ai-provider", default=None,
              type=click.Choice(["anthropic", "openai", "groq"]),
              help="Enable AI analysis (optional)")
@click.option("--ai-key", default=None, help="API key for AI provider")
@click.option("--ai-model", default=None, help="Model override")
@click.option("--verbose", "-v", is_flag=True)
def scan(target, modules, output, fmt, report, ai_provider, ai_key, ai_model, verbose):
    config = ArgusConfig(
        target=target,
        output_dir=output,
        verbose=verbose,
        modules=modules.split(","),
        ai_provider=ai_provider or "anthropic",
        ai_api_key=ai_key or "",
        ai_model=ai_model or "",
    )
    result = ScanResult(target=target, status=ScanStatus.RUNNING)

    async def _run():
        with Progress(SpinnerColumn(), TextColumn("[progress.description]{task.description}"), transient=True) as p:
            mod_list = config.modules

            if "recon" in mod_list:
                p.add_task("[cyan]Recon...", total=None)
                from argus.modules.recon.scanner import run as r
                await r(config, result)

            if "web" in mod_list:
                p.add_task("[yellow]Web pentest...", total=None)
                from argus.modules.web.scanner import run as r
                await r(config, result)

            if "network" in mod_list:
                p.add_task("[blue]Network scan...", total=None)
                from argus.modules.network.scanner import run as r
                await r(config, result)

            if "ai" in mod_list:
                p.add_task("[magenta]AI red team...", total=None)
                from argus.modules.ai.tester import run as r
                await r(config, result)

            if "qa" in mod_list:
                p.add_task("[bold cyan]QA compliance scan...", total=None)
                from argus.modules.qa.scanner import run as r
                await r(config, result)

            if ai_provider:
                p.add_task("[bold green]AI analyzing findings...", total=None)
                from argus.modules.ai.analyzer import run as r
                await r(config, result)

        result.status = ScanStatus.DONE
        from datetime import datetime
        result.finished_at = datetime.utcnow()

    _run_async(_run())

    print_findings(result)
    print_summary(result)

    try:
        from argus.modules.dashboard.store import save_scan
        save_scan(result)
    except Exception:
        pass

    ai_meta = result.metadata.get("ai_analysis", {})
    if ai_meta.get("executive_summary"):
        console.print(f"\n[bold green]AI Summary:[/bold green] {ai_meta['executive_summary']}")
        console.print(f"[bold]Risk Score:[/bold] {ai_meta.get('risk_score', 'N/A')}/100")

    if report and fmt in ("pdf", "docx"):
        from argus.modules.report.generator import generate
        path = generate(result, fmt=fmt, output_dir=output)
        console.print(f"\n[bold green]Report:[/bold green] {path}")

    if fmt == "json" or verbose:
        os.makedirs(output, exist_ok=True)
        from datetime import datetime
        ts = datetime.utcnow().strftime("%Y%m%d_%H%M%S")
        safe = target.replace("https://","").replace("http://","").replace("/","_")
        jpath = os.path.join(output, f"argus_{safe}_{ts}.json")
        with open(jpath, "w") as f:
            json.dump({
                "target":   result.target,
                "findings": [fi.to_dict() for fi in result.findings],
                "metadata": result.metadata,
                "summary":  result.summary(),
            }, f, indent=2)
        console.print(f"[dim]JSON: {jpath}[/dim]")

@cli.command()
@click.option("--target", "-t", required=True)
@click.option("--output", "-o", default="./argus_output")
@click.option("--format", "-f", "fmt", default="pdf",
              type=click.Choice(["pdf","docx","json"]))
@click.option("--ai-provider", default=None,
              type=click.Choice(["anthropic", "openai", "groq"]))
@click.option("--ai-key", default=None)
@click.option("--ai-model", default=None)
def web(target, output, fmt, ai_provider, ai_key, ai_model):
    config = ArgusConfig(
        target=target, output_dir=output, modules=["web"],
        ai_provider=ai_provider or "anthropic",
        ai_api_key=ai_key or "", ai_model=ai_model or "",
    )
    result = ScanResult(target=target, status=ScanStatus.RUNNING)

    async def _run():
        from argus.modules.web.scanner import run as web_run
        with Progress(SpinnerColumn(), TextColumn("[yellow]Web pentest..."), transient=True):
            await web_run(config, result)
        if ai_provider:
            from argus.modules.ai.analyzer import run as analyze_run
            with Progress(SpinnerColumn(), TextColumn("[green]AI analyzing..."), transient=True):
                await analyze_run(config, result)

    _run_async(_run())
    result.status = ScanStatus.DONE
    print_findings(result)
    print_summary(result)
    if fmt in ("pdf", "docx"):
        from argus.modules.report.generator import generate
        path = generate(result, fmt=fmt, output_dir=output)
        console.print(f"[bold green]Report:[/bold green] {path}")

@cli.command("ai-test")
@click.option("--endpoint", "-e", required=True)
@click.option("--output", "-o", default="./argus_output")
@click.option("--format", "-f", "fmt", default="pdf",
              type=click.Choice(["pdf","docx","json"]))
def ai_test(endpoint, output, fmt):
    config = ArgusConfig(target=endpoint, output_dir=output, modules=["ai"])
    result = ScanResult(target=endpoint, status=ScanStatus.RUNNING)

    async def _run():
        from argus.modules.ai.tester import run as ai_run
        with Progress(SpinnerColumn(), TextColumn("[magenta]AI red team..."), transient=True):
            await ai_run(config, result)

    _run_async(_run())
    result.status = ScanStatus.DONE
    print_findings(result)
    print_summary(result)
    if fmt in ("pdf", "docx"):
        from argus.modules.report.generator import generate
        path = generate(result, fmt=fmt, output_dir=output)
        console.print(f"[bold green]Report:[/bold green] {path}")

@cli.command()
@click.option("--target", "-t", required=True)
@click.option("--output", "-o", default="./argus_output")
def recon(target, output):
    config = ArgusConfig(target=target, output_dir=output, modules=["recon"])
    result = ScanResult(target=target, status=ScanStatus.RUNNING)

    async def _run():
        from argus.modules.recon.scanner import run as recon_run
        with Progress(SpinnerColumn(), TextColumn("[cyan]Recon..."), transient=True):
            await recon_run(config, result)

    _run_async(_run())
    result.status = ScanStatus.DONE
    print_findings(result)
    subs = result.metadata.get("recon", {}).get("subdomains", [])
    if subs:
        console.print(f"\n[bold cyan]Subdomains ({len(subs)}):[/bold cyan]")
        for s in subs[:50]:
            console.print(f"  [dim]·[/dim] {s}")
        if len(subs) > 50:
            console.print(f"  [dim]... and {len(subs)-50} more[/dim]")

@cli.command()
@click.argument("input_file")
@click.option("--format", "-f", "fmt", default="pdf",
              type=click.Choice(["pdf","docx"]))
@click.option("--output", "-o", default="./argus_output")
def report(input_file, fmt, output):
    with open(input_file) as f:
        data = json.load(f)
    from argus.core.models import Finding, Severity
    result = ScanResult(target=data["target"], status=ScanStatus.DONE)
    result.metadata = data.get("metadata", {})
    for fd in data.get("findings", []):
        result.add_finding(Finding(
            title=fd["title"], severity=Severity(fd["severity"]),
            description=fd["description"], evidence=fd.get("evidence",""),
            cve=fd.get("cve"), remediation=fd.get("remediation",""),
            module=fd.get("module",""),
        ))
    from argus.modules.report.generator import generate
    path = generate(result, fmt=fmt, output_dir=output)
    console.print(f"[bold green]Report:[/bold green] {path}")

@cli.command()
@click.option("--input", "-i", "input_file", required=True,
              help="JSON findings file from a previous scan")
@click.option("--provider", "-p", required=True,
              type=click.Choice(["anthropic", "openai", "groq"]))
@click.option("--api-key", "-k", required=True)
@click.option("--model", "-m", default=None)
@click.option("--output", "-o", default="./argus_output")
@click.option("--format", "-f", "fmt", default="pdf",
              type=click.Choice(["pdf","docx"]))
def analyze(input_file, provider, api_key, model, output, fmt):
    with open(input_file) as f:
        data = json.load(f)

    from argus.core.models import Finding, Severity
    config = ArgusConfig(
        target=data["target"], output_dir=output,
        ai_provider=provider, ai_api_key=api_key,
        ai_model=model or "",
    )
    result = ScanResult(target=data["target"], status=ScanStatus.DONE)
    result.metadata = data.get("metadata", {})
    for fd in data.get("findings", []):
        result.add_finding(Finding(
            title=fd["title"], severity=Severity(fd["severity"]),
            description=fd["description"], evidence=fd.get("evidence",""),
            cve=fd.get("cve"), remediation=fd.get("remediation",""),
            module=fd.get("module",""),
        ))

    async def _run():
        from argus.modules.ai.analyzer import run as analyze_run
        with Progress(SpinnerColumn(), TextColumn("[green]AI analyzing..."), transient=True):
            await analyze_run(config, result)

    _run_async(_run())

    ai_meta = result.metadata.get("ai_analysis", {})
    if ai_meta.get("executive_summary"):
        console.print(f"\n[bold green]Executive Summary:[/bold green] {ai_meta['executive_summary']}")
        console.print(f"[bold]Risk Score:[/bold] {ai_meta.get('risk_score','N/A')}/100")

    print_findings(result)

    from argus.modules.report.generator import generate
    path = generate(result, fmt=fmt, output_dir=output)
    console.print(f"[bold green]Report:[/bold green] {path}")

@cli.command()
@click.option("--target", "-t", required=True)
@click.option("--output", "-o", default="./argus_output")
@click.option("--format", "-f", "fmt", default="pdf",
              type=click.Choice(["pdf","docx","json"]))
def qa(target, output, fmt):
    config = ArgusConfig(target=target, output_dir=output, modules=["qa"])
    result = ScanResult(target=target, status=ScanStatus.RUNNING)

    async def _run():
        from argus.modules.qa.scanner import run as qa_run
        with Progress(SpinnerColumn(), TextColumn("[cyan]QA compliance scan..."), transient=True):
            await qa_run(config, result)

    _run_async(_run())
    result.status = ScanStatus.DONE
    print_findings(result)
    print_summary(result)

    qa_meta = result.metadata.get("qa_compliance", {})
    if qa_meta:
        console.print(f"\n[bold]QA Compliance Score:[/bold] [{'green' if qa_meta['score']>=85 else 'yellow' if qa_meta['score']>=70 else 'red'}]{qa_meta['score']}/100[/] — {qa_meta['level']}")

    if fmt in ("pdf","docx"):
        from argus.modules.report.generator import generate
        path = generate(result, fmt=fmt, output_dir=output)
        console.print(f"[bold green]Report:[/bold green] {path}")

@cli.group()
def suite():
    pass

@suite.command("create")
@click.argument("name")
@click.option("--target", "-t", default="", help="Default target URL")
@click.option("--description", "-d", default="")
def suite_create(name, target, description):
    from argus.modules.testmanager.manager import create_suite
    s = create_suite(name, description, target)
    console.print(f"[bold green]✓[/bold green] Suite created: [bold]{name}[/bold] (ID: {s['id'][:8]}...)")

@suite.command("list")
def suite_list():
    from argus.modules.testmanager.manager import list_suites
    from rich.table import Table
    from rich import box
    suites = list_suites()
    if not suites:
        console.print("[dim]No test suites yet. Create one: argus suite create <name>[/dim]")
        return
    t = Table(box=box.SIMPLE_HEAVY, header_style="bold #9B59B6")
    t.add_column("ID", width=10)
    t.add_column("Name", width=25)
    t.add_column("Target", width=30)
    t.add_column("Tests", width=8)
    for s in suites:
        t.add_row(s["id"][:8], s["name"], s.get("target",""), str(s.get("test_count",0)))
    console.print(t)

@suite.command("add-test")
@click.argument("suite_id")
@click.argument("name")
@click.option("--type", "test_type", default="api",
              type=click.Choice(["api","browser","functional","security"]))
@click.option("--description", "-d", default="")
def suite_add_test(suite_id, name, test_type, description):
    from argus.modules.testmanager.manager import list_suites, create_test_case
    suites = {s["id"][:8]: s["id"] for s in list_suites()}
    full_id = suites.get(suite_id, suite_id)
    tc = create_test_case(full_id, name, description, test_type)
    console.print(f"[bold green]✓[/bold green] Test case added: [bold]{name}[/bold]")

@suite.command("run")
@click.argument("suite_id")
@click.option("--target", "-t", required=True)
@click.option("--format", "-f", "fmt", default="pdf", type=click.Choice(["pdf","docx","json"]))
@click.option("--output", "-o", default="./argus_output")
@click.option("--ai-provider", default=None, type=click.Choice(["anthropic","openai","groq"]))
@click.option("--ai-key", default=None)
def suite_run(suite_id, target, fmt, output, ai_provider, ai_key):
    from argus.modules.testmanager.manager import list_suites
    suites = {s["id"][:8]: s["id"] for s in list_suites()}
    full_id = suites.get(suite_id, suite_id)

    config = ArgusConfig(
        target=target, output_dir=output,
        ai_provider=ai_provider or "", ai_api_key=ai_key or "",
    )

    async def _run():
        from argus.modules.testmanager.runner import run_full_suite
        with Progress(SpinnerColumn(), TextColumn("[bold #9B59B6]Running full test suite..."), transient=True):
            return await run_full_suite(full_id, target, config)

    results = _run_async(_run())

    func = results.get("functional", {})
    sec  = results.get("security", {})
    comp = results.get("compliance", {})

    console.print(f"\n[bold]Functional:[/bold] {func.get('passed',0)}/{func.get('total',0)} passed ({func.get('pass_pct',0)}%)")
    console.print(f"[bold]Security findings:[/bold] {sec.get('total_findings',0)} (Critical: [red]{sec.get('critical',0)}[/red], High: [yellow]{sec.get('high',0)}[/yellow])")
    console.print(f"[bold]Compliance score:[/bold] {comp.get('score','N/A')}/100")

    if fmt in ("pdf","docx"):
        from argus.modules.report.generator import generate_full_report
        path = generate_full_report(results, output_dir=output)
        console.print(f"[bold green]Full Report:[/bold green] {path}")

@cli.group()
def mock():
    pass

@mock.command("list")
def mock_list():
    from argus.modules.mockserver.server import list_mock_routes
    from rich.table import Table
    from rich import box
    routes = list_mock_routes()
    if not routes:
        console.print("[dim]No mock routes. Add with: argus mock add GET /api/health[/dim]")
        return
    t = Table(box=box.SIMPLE_HEAVY, header_style="bold #9B59B6")
    t.add_column("Method", width=8)
    t.add_column("Path", width=30)
    t.add_column("Status", width=8)
    t.add_column("Hits", width=6)
    for r in routes:
        t.add_row(r["method"], r["path"], str(r["status"]), str(r.get("hit_count",0)))
    console.print(t)

@mock.command("start")
@click.option("--port", default=4321)
def mock_start(port):
    async def _run():
        from argus.modules.mockserver.server import start_mock_server
        runner = await start_mock_server(port=port)
        console.print(f"[bold green]✓[/bold green] Mock server running at http://127.0.0.1:{port}")
        console.print("[dim]Press Ctrl+C to stop[/dim]")
        try:
            await asyncio.sleep(999999)
        except KeyboardInterrupt:
            await runner.cleanup()
    _run_async(_run())

@mock.command("seed")
def mock_seed():
    from argus.modules.mockserver.server import save_mock_route, get_default_mocks
    for m in get_default_mocks():
        save_mock_route(m["method"], m["path"], m["status"], m["response"])
    console.print(f"[bold green]✓[/bold green] {len(get_default_mocks())} default mock routes added")

@cli.group()
def plugin():
    pass

@plugin.command("list")
def plugin_list():
    from argus.modules.plugins.manager import list_installed, list_available
    from rich.table import Table
    from rich import box

    installed = {p["name"]: p for p in list_installed()}

    table = Table(title="[bold #9B59B6]Argus Plugins[/bold #9B59B6]",
                  box=box.SIMPLE_HEAVY, header_style="bold #9B59B6")
    table.add_column("Name",        width=20)
    table.add_column("Version",     width=10)
    table.add_column("Status",      width=12)
    table.add_column("Description", width=45)

    available = list_available()
    for name, info in available.items():
        status = "[green]installed[/green]" if name in installed else "[dim]available[/dim]"
        table.add_row(name, info.get("version","?"), status, info.get("description",""))
    console.print(table)

@plugin.command("install")
@click.argument("name")
def plugin_install(name):
    from argus.modules.plugins.manager import install
    with console.status(f"[bold #9B59B6]Installing {name}...[/bold #9B59B6]"):
        ok, msg = install(name)
    if ok:
        console.print(f"[bold green]✓[/bold green] {msg}")
    else:
        console.print(f"[bold red]✗[/bold red] {msg}")

@plugin.command("remove")
@click.argument("name")
def plugin_remove(name):
    from argus.modules.plugins.manager import remove
    ok, msg = remove(name)
    if ok:
        console.print(f"[bold green]✓[/bold green] {msg}")
    else:
        console.print(f"[bold red]✗[/bold red] {msg}")

@cli.command()
@click.option("--limit", "-n", default=20, help="Number of scans to show")
def history(limit):
    from argus.modules.dashboard.store import list_scans
    from rich.table import Table
    from rich import box

    scans = list_scans(limit)
    if not scans:
        console.print("[dim]No scan history yet.[/dim]")
        return

    table = Table(title="[bold #9B59B6]Scan History[/bold #9B59B6]",
                  box=box.SIMPLE_HEAVY, header_style="bold #9B59B6")
    table.add_column("ID",      width=5)
    table.add_column("Target",  width=30)
    table.add_column("Status",  width=10)
    table.add_column("CRIT",    width=6)
    table.add_column("HIGH",    width=6)
    table.add_column("MED",     width=6)
    table.add_column("Total",   width=7)
    table.add_column("Date",    width=20)

    for s in scans:
        status_color = "green" if s["status"] == "done" else "red"
        table.add_row(
            str(s["id"]),
            s["target"][:30],
            f"[{status_color}]{s['status']}[/{status_color}]",
            f"[red]{s['critical']}[/red]"   if s["critical"] else "0",
            f"[yellow]{s['high']}[/yellow]" if s["high"]     else "0",
            str(s["medium"]),
            str(s["total"]),
            s["started_at"][:16] if s["started_at"] else "-",
        )
    console.print(table)

@cli.command()
@click.argument("scan_id", type=int)
@click.option("--format", "-f", "fmt", default="pdf", type=click.Choice(["pdf","docx"]))
@click.option("--output", "-o", default="./argus_output")
def rescan_report(scan_id, fmt, output):
    from argus.modules.dashboard.store import get_scan
    result = get_scan(scan_id)
    if not result:
        console.print(f"[red]Scan #{scan_id} not found[/red]")
        return
    from argus.modules.report.generator import generate
    path = generate(result, fmt=fmt, output_dir=output)
    console.print(f"[bold green]Report:[/bold green] {path}")

if __name__ == "__main__":
    cli()

