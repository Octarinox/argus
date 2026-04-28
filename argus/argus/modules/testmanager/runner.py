from __future__ import annotations
import asyncio
import json
import re
import subprocess
import sys
import time
from datetime import datetime
from typing import AsyncGenerator, Optional

import httpx

from argus.core.models import ArgusConfig, ScanResult, ScanStatus

class StepResult:
    def __init__(self, name: str, passed: bool, duration: float,
                 error: str = "", evidence: str = ""):
        self.name     = name
        self.passed   = passed
        self.duration = duration
        self.error    = error
        self.evidence = evidence

    def to_dict(self) -> dict:
        return {
            "name":     self.name,
            "passed":   self.passed,
            "duration": round(self.duration, 3),
            "error":    self.error,
            "evidence": self.evidence,
        }

class TestCaseResult:
    def __init__(self, tc_id: str, name: str):
        self.tc_id    = tc_id
        self.name     = name
        self.steps:   list[StepResult] = []
        self.passed   = True
        self.duration = 0.0
        self.screenshot: Optional[str] = None

    def add_step(self, step: StepResult):
        self.steps.append(step)
        if not step.passed:
            self.passed = False
        self.duration += step.duration

    def to_dict(self) -> dict:
        return {
            "tc_id":    self.tc_id,
            "name":     self.name,
            "passed":   self.passed,
            "duration": round(self.duration, 3),
            "steps":    [s.to_dict() for s in self.steps],
            "screenshot": self.screenshot,
        }

async def _execute_api_step(step: dict, client: httpx.AsyncClient) -> StepResult:
    name    = step.get("name", "API call")
    method  = step.get("method", "GET").upper()
    url     = step.get("url", "")
    headers = step.get("headers", {})
    body    = step.get("body", None)
    expect_status = step.get("expect_status", 200)
    expect_body   = step.get("expect_body", "")
    expect_header = step.get("expect_header", {})

    start = time.monotonic()
    try:
        r = await client.request(method, url, headers=headers,
                                 json=body if body else None, timeout=15)
        elapsed = time.monotonic() - start

        errors = []
        if r.status_code != expect_status:
            errors.append(f"Status: expected {expect_status}, got {r.status_code}")
        if expect_body and expect_body not in r.text:
            errors.append(f"Body: '{expect_body}' not found in response")
        for h, v in expect_header.items():
            if r.headers.get(h, "").lower() != v.lower():
                errors.append(f"Header {h}: expected '{v}', got '{r.headers.get(h,'missing')}'")

        passed  = len(errors) == 0
        evidence = f"{method} {url} → HTTP {r.status_code} ({len(r.content)} bytes)"
        return StepResult(name, passed, elapsed, "\n".join(errors), evidence)

    except Exception as e:
        elapsed = time.monotonic() - start
        return StepResult(name, False, elapsed, str(e))

async def _execute_browser_step(step: dict, page) -> StepResult:
    name      = step.get("name", "Browser action")
    action    = step.get("action", "navigate")
    selector  = step.get("selector", "")
    value     = step.get("value", "")
    url       = step.get("url", "")
    expect    = step.get("expect", "")

    start = time.monotonic()
    try:
        if action == "navigate":
            await page.goto(url, timeout=15000)
        elif action == "click":
            await page.click(selector, timeout=8000)
        elif action == "fill":
            await page.fill(selector, value, timeout=8000)
        elif action == "submit":
            await page.press(selector or "body", "Enter")
        elif action == "wait":
            await page.wait_for_selector(selector, timeout=8000)
        elif action == "assert_text":
            content = await page.text_content(selector or "body")
            if expect not in (content or ""):
                return StepResult(name, False, time.monotonic()-start,
                                  f"Expected '{expect}' in text, got: {(content or '')[:100]}")
        elif action == "assert_url":
            current = page.url
            if expect not in current:
                return StepResult(name, False, time.monotonic()-start,
                                  f"Expected URL to contain '{expect}', got: {current}")
        elif action == "assert_visible":
            visible = await page.is_visible(selector)
            if not visible:
                return StepResult(name, False, time.monotonic()-start,
                                  f"Element '{selector}' not visible")

        elapsed = time.monotonic() - start
        return StepResult(name, True, elapsed, "", f"Action '{action}' on '{selector or url}'")

    except Exception as e:
        elapsed = time.monotonic() - start
        return StepResult(name, False, elapsed, str(e))

async def run_functional_tests(test_cases: list[dict], target: str) -> list[TestCaseResult]:
    results = []

    async with httpx.AsyncClient(follow_redirects=True, verify=False) as client:
        for tc in test_cases:
            tc_result = TestCaseResult(tc["id"], tc["name"])
            tc_type   = tc.get("type", "functional")
            steps     = tc.get("steps", [])

            if tc_type == "api" or tc_type == "functional":
                for step in steps:
                    step_result = await _execute_api_step(step, client)
                    tc_result.add_step(step_result)

            elif tc_type == "browser":
                try:
                    from playwright.async_api import async_playwright
                    async with async_playwright() as pw:
                        browser = await pw.chromium.launch(headless=True)
                        context = await browser.new_context(
                            viewport={"width": 1280, "height": 720},
                            ignore_https_errors=True,
                        )
                        page = await context.new_page()
                        for step in steps:
                            step_result = await _execute_browser_step(step, page)
                            tc_result.add_step(step_result)
                        if not tc_result.passed:
                            screenshot_path = f"/tmp/argus_screenshot_{tc['id'][:8]}.png"
                            await page.screenshot(path=screenshot_path)
                            tc_result.screenshot = screenshot_path
                        await browser.close()
                except ImportError:
                    tc_result.add_step(StepResult(
                        "Playwright", False, 0,
                        "Playwright not installed. Run: playwright install chromium"
                    ))

            results.append(tc_result)

    return results

async def run_dast_background(target: str, config: ArgusConfig) -> ScanResult:
    result = ScanResult(target=target, status=ScanStatus.RUNNING)

    from argus.modules.web.scanner import run as web_run
    from argus.modules.qa.scanner  import run as qa_run

    result = await web_run(config, result)
    result = await qa_run(config, result)
    result.status = ScanStatus.DONE
    result.finished_at = datetime.utcnow()
    return result

async def run_dependency_scan(project_path: str = ".") -> list[dict]:
    vulnerabilities = []

    try:
        proc = await asyncio.create_subprocess_exec(
            sys.executable, "-m", "pip_audit", "--format", "json",
            stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE,
        )
        stdout, _ = await asyncio.wait_for(proc.communicate(), timeout=60)
        data = json.loads(stdout.decode())
        for vuln in data.get("dependencies", []):
            for v in vuln.get("vulns", []):
                vulnerabilities.append({
                    "package":     vuln.get("name"),
                    "version":     vuln.get("version"),
                    "vuln_id":     v.get("id"),
                    "description": v.get("description",""),
                    "fix":         v.get("fix_versions", []),
                    "ecosystem":   "python",
                    "severity":    "HIGH",
                })
    except Exception:
        pass

    try:
        proc = await asyncio.create_subprocess_exec(
            "npm", "audit", "--json",
            cwd=project_path,
            stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE,
        )
        stdout, _ = await asyncio.wait_for(proc.communicate(), timeout=60)
        data = json.loads(stdout.decode())
        for name, info in data.get("vulnerabilities", {}).items():
            vulnerabilities.append({
                "package":     name,
                "version":     info.get("range","?"),
                "vuln_id":     info.get("via",[{}])[0] if isinstance(info.get("via",[{}])[0], str) else "?",
                "description": info.get("title",""),
                "fix":         [info.get("fixAvailable","")],
                "ecosystem":   "nodejs",
                "severity":    info.get("severity","medium").upper(),
            })
    except Exception:
        pass

    return vulnerabilities

async def run_full_suite(
    suite_id: str,
    target: str,
    config: ArgusConfig,
) -> dict:
    from argus.modules.testmanager.manager import list_test_cases, save_run, update_test_result

    test_cases = list_test_cases(suite_id)
    started_at = datetime.utcnow().isoformat()

    functional_task = asyncio.create_task(run_functional_tests(test_cases, target))
    dast_task       = asyncio.create_task(run_dast_background(target, config))
    deps_task       = asyncio.create_task(run_dependency_scan())

    functional_results, dast_result, dep_vulns = await asyncio.gather(
        functional_task, dast_task, deps_task
    )

    total    = len(functional_results)
    passed   = sum(1 for r in functional_results if r.passed)
    failed   = total - passed
    pass_pct = round(passed / total * 100) if total else 100

    for r in functional_results:
        update_test_result(r.tc_id, "passed" if r.passed else "failed", r.to_dict())

    results = {
        "status":     "done",
        "started_at": started_at,
        "functional": {
            "total": total, "passed": passed, "failed": failed,
            "pass_pct": pass_pct,
            "cases": [r.to_dict() for r in functional_results],
        },
        "security": {
            "total_findings": len(dast_result.findings),
            "critical": sum(1 for f in dast_result.findings if f.severity.value == "critical"),
            "high":     sum(1 for f in dast_result.findings if f.severity.value == "high"),
            "medium":   sum(1 for f in dast_result.findings if f.severity.value == "medium"),
            "low":      sum(1 for f in dast_result.findings if f.severity.value == "low"),
            "findings": [f.to_dict() for f in dast_result.findings],
        },
        "compliance": dast_result.metadata.get("qa_compliance", {}),
        "dependencies": {
            "total_vulns": len(dep_vulns),
            "vulns": dep_vulns,
        },
    }

    run_id = save_run(suite_id, target, results)
    results["run_id"] = run_id
    return results
