from __future__ import annotations
import asyncio
import re
import time
from urllib.parse import urljoin, urlparse

import httpx

from argus.core.models import ArgusConfig, Finding, ScanResult, Severity

ASVS_CHECKS = {
    "V2.1.1":  "Verify password length minimum 12 characters",
    "V2.1.7":  "Verify passwords checked against breach databases",
    "V2.1.12": "Verify password input field allows paste",
    "V2.4.1":  "Verify passwords stored with bcrypt/scrypt/Argon2",

    "V3.2.1":  "Verify session tokens have sufficient randomness (min 64 bits)",
    "V3.2.3":  "Verify session tokens stored securely in cookies",
    "V3.3.1":  "Verify logout invalidates session server-side",
    "V3.4.1":  "Verify cookie-based tokens have SameSite attribute",

    "V5.1.1":  "Verify HTTP request parameter pollution protection",
    "V5.2.1":  "Verify all untrusted HTML sanitized with DOMPurify or equivalent",
    "V5.3.1":  "Verify output encoding for current output context",

    "V6.2.1":  "Verify random values use OS-provided CSPRNG",
    "V6.2.2":  "Verify no weak algorithms: MD5, SHA1, DES, RC4",

    "V9.1.1":  "Verify TLS used for all connections",
    "V9.1.2":  "Verify TLS 1.2+ only, no TLS 1.0 or 1.1",
    "V9.1.3":  "Verify only strong cipher suites enabled",

    "V13.1.1": "Verify API uses consistent and secure URL structure",
    "V13.2.1": "Verify RESTful API uses HTTP method validation",
    "V13.3.1": "Verify API rate limiting implemented",
}

ISO_CHECKS = {
    "Functional Suitability":    ["Correct HTTP status codes", "Consistent response format", "API contract compliance"],
    "Reliability":               ["Error handling", "Graceful degradation", "No 500 errors on bad input"],
    "Security":                  ["Authentication", "Authorization", "Data encryption", "Input validation"],
    "Performance Efficiency":    ["Response time < 2s", "No excessive redirects", "Compressed responses"],
    "Usability":                 ["Meaningful error messages", "Consistent UI", "Accessibility headers"],
    "Maintainability":           ["API versioning", "Deprecation headers", "Documentation endpoint"],
    "Portability":               ["CORS policy", "Content negotiation", "Encoding declaration"],
}

async def _check_tls(url: str, client: httpx.AsyncClient) -> list[Finding]:
    findings = []
    parsed = urlparse(url)
    if parsed.scheme != "https":
        findings.append(Finding(
            title="QA/ASVS V9.1.1 — No TLS",
            severity=Severity.CRITICAL,
            description="OWASP ASVS V9.1.1: All connections must use TLS.\nISO 25010: Security — Data encryption",
            evidence=f"URL scheme: {parsed.scheme}",
            remediation="Enable HTTPS. Redirect all HTTP traffic to HTTPS (301).",
            module="qa/tls",
        ))
        return findings

    http_url = url.replace("https://", "http://", 1)
    try:
        r = await client.get(http_url, follow_redirects=False, timeout=8)
        if r.status_code not in (301, 302, 307, 308):
            findings.append(Finding(
                title="QA/ASVS V9.1.1 — No HTTP→HTTPS redirect",
                severity=Severity.MEDIUM,
                description="HTTP requests not automatically redirected to HTTPS.\nOWASP ASVS V9.1.1",
                evidence=f"GET {http_url} → HTTP {r.status_code} (expected 301/302)",
                remediation="Configure permanent redirect: HTTP 301 from http:// to https://",
                module="qa/tls",
            ))
    except Exception:
        pass
    return findings

async def _check_response_quality(url: str, client: httpx.AsyncClient) -> list[Finding]:
    findings = []
    try:
        start = time.monotonic()
        r = await client.get(url, timeout=15)
        elapsed = time.monotonic() - start

        if elapsed > 3.0:
            findings.append(Finding(
                title=f"QA/ISO 25010 — Slow response time: {elapsed:.2f}s",
                severity=Severity.LOW,
                description=f"Response time {elapsed:.2f}s exceeds 3s threshold.\nISO 25010: Performance Efficiency",
                evidence=f"GET {url} → {elapsed:.2f}s",
                remediation="Optimize server response time: enable caching, CDN, compression.",
                module="qa/performance",
            ))

        ct = r.headers.get("content-type", "")
        if not ct:
            findings.append(Finding(
                title="QA/ISO 25010 — Missing Content-Type header",
                severity=Severity.LOW,
                description="No Content-Type header — browser may misinterpret response.\nISO 25010: Usability",
                evidence=f"GET {url} — Content-Type absent",
                remediation="Set explicit Content-Type on all responses.",
                module="qa/headers",
            ))
        elif "charset" not in ct.lower() and "text" in ct.lower():
            findings.append(Finding(
                title="QA/ISO 25010 — Content-Type missing charset",
                severity=Severity.LOW,
                description="Text Content-Type without charset declaration.\nISO 25010: Portability",
                evidence=f"Content-Type: {ct}",
                remediation="Add charset: Content-Type: text/html; charset=utf-8",
                module="qa/headers",
            ))

        if "gzip" not in r.headers.get("content-encoding","") and len(r.content) > 10240:
            findings.append(Finding(
                title="QA/ISO 25010 — No response compression",
                severity=Severity.LOW,
                description=f"Response {len(r.content)//1024}KB not compressed.\nISO 25010: Performance Efficiency",
                evidence=f"Content-Encoding: {r.headers.get('content-encoding','absent')}",
                remediation="Enable gzip/brotli compression on web server.",
                module="qa/performance",
            ))

        bad_url = url.rstrip("/") + "/!@#$%invalid"
        try:
            r_bad = await client.get(bad_url, timeout=8)
            if r_bad.status_code == 500:
                findings.append(Finding(
                    title="QA/ASVS V7.1.1 — 500 error on invalid input",
                    severity=Severity.HIGH,
                    description="Server returns 500 on malformed input — stack trace may be exposed.\nOWASP ASVS V7.1.1 | ISO 25010: Reliability",
                    evidence=f"GET {bad_url} → HTTP 500",
                    remediation="Implement global exception handler. Return 400/404 for bad requests, never expose stack traces.",
                    module="qa/errors",
                ))
            if r_bad.status_code >= 400:
                body = r_bad.text.lower()
                if any(kw in body for kw in ["traceback", "stack trace", "at line", "exception in", "sqlexception", "syntaxerror"]):
                    findings.append(Finding(
                        title="QA/ASVS V7.1.2 — Stack trace exposed in error response",
                        severity=Severity.HIGH,
                        description="Error response contains stack trace — exposes internal implementation details.\nOWASP ASVS V7.1.2 | CWE: CWE-209",
                        evidence=f"GET {bad_url} → stack trace in response body",
                        remediation="Disable debug mode in production. Implement custom error pages.",
                        module="qa/errors",
                    ))
        except Exception:
            pass

    except Exception as e:
        findings.append(Finding(
            title="QA — Response check error",
            severity=Severity.INFO,
            description=str(e), module="qa",
        ))
    return findings

async def _check_api_quality(base_url: str, client: httpx.AsyncClient) -> list[Finding]:
    findings = []

    api_paths = ["/api", "/api/v1", "/api/v2", "/v1", "/v2"]
    has_versioned_api = False
    for path in api_paths:
        try:
            r = await client.get(urljoin(base_url, path), timeout=6)
            if r.status_code not in (404,):
                has_versioned_api = True
                break
        except Exception:
            continue

    if has_versioned_api:
        api_url = urljoin(base_url, "/api/v1")
        try:
            responses = await asyncio.gather(*[
                client.get(api_url, timeout=5) for _ in range(10)
            ])
            statuses = [r.status_code for r in responses if not isinstance(r, Exception)]
            if 429 not in statuses:
                findings.append(Finding(
                    title="QA/ASVS V13.3.1 — No API rate limiting",
                    severity=Severity.HIGH,
                    description="API endpoint accepts 10 rapid requests without rate limiting.\nOWASP ASVS V13.3.1 | ISO 25010: Security",
                    evidence=f"10 requests to {api_url} — no HTTP 429 returned",
                    remediation="Implement rate limiting: max 100 req/min per IP. Return 429 with Retry-After header.",
                    module="qa/api",
                ))
        except Exception:
            pass

    graphql_url = urljoin(base_url, "/graphql")
    try:
        r = await client.post(graphql_url,
                              json={"query":"{__schema{types{name}}}"},
                              timeout=6)
        if r.status_code == 200 and "__schema" in r.text:
            findings.append(Finding(
                title="QA/ASVS V13.4.1 — GraphQL introspection enabled in production",
                severity=Severity.MEDIUM,
                description="GraphQL introspection exposes full API schema to attackers.\nOWASP ASVS V13.4.1",
                evidence=f"POST {graphql_url} with __schema query → 200 OK",
                remediation="Disable introspection in production: set introspection=False.",
                module="qa/graphql",
            ))
    except Exception:
        pass

    return findings

async def _check_caching(url: str, client: httpx.AsyncClient) -> list[Finding]:
    findings = []
    try:
        auth_urls = [
            urljoin(url, "/account"),
            urljoin(url, "/profile"),
            urljoin(url, "/dashboard"),
            urljoin(url, "/settings"),
        ]
        for aurl in auth_urls:
            try:
                r = await client.get(aurl, timeout=6)
                if r.status_code in (200, 302):
                    cc = r.headers.get("cache-control","").lower()
                    pragma = r.headers.get("pragma","").lower()
                    if "no-store" not in cc and "no-cache" not in cc:
                        findings.append(Finding(
                            title="QA/ASVS V8.3.4 — Sensitive page may be cached",
                            severity=Severity.MEDIUM,
                            description=f"Potentially sensitive URL missing cache-control directives.\nOWASP ASVS V8.3.4 | CWE: CWE-524",
                            evidence=f"GET {aurl}\nCache-Control: {cc or 'absent'}",
                            remediation="Add Cache-Control: no-store, no-cache to all authenticated/sensitive pages.",
                            module="qa/caching",
                        ))
                        break
            except Exception:
                continue
    except Exception:
        pass
    return findings

async def _check_dependency_disclosure(url: str, client: httpx.AsyncClient) -> list[Finding]:
    findings = []
    try:
        r = await client.get(url, timeout=10)
        body = r.text

        patterns = [
            (r'jquery[/-](\d+\.\d+\.\d+)', "jQuery", Severity.LOW),
            (r'bootstrap[/-](\d+\.\d+\.\d+)', "Bootstrap", Severity.LOW),
            (r'angular[/-]v?(\d+\.\d+\.\d+)', "Angular", Severity.LOW),
            (r'react[/-]v?(\d+\.\d+\.\d+)', "React", Severity.LOW),
            (r'wordpress[/-](\d+\.\d+\.\d+)', "WordPress", Severity.MEDIUM),
            (r'wp-content/themes/([^/"\s]+)', "WordPress Theme", Severity.LOW),
            (r'drupal[/-]v?(\d+\.\d+)', "Drupal", Severity.MEDIUM),
            (r'struts[/-]v?(\d+\.\d+)', "Struts", Severity.HIGH),
        ]

        for pattern, name, severity in patterns:
            match = re.search(pattern, body, re.IGNORECASE)
            if match:
                version = match.group(1)
                findings.append(Finding(
                    title=f"QA/ASVS V14.3.3 — {name} version disclosed: {version}",
                    severity=severity,
                    description=f"{name} version {version} found in page source — enables targeted attacks.\nOWASP ASVS V14.3.3 | CWE: CWE-200",
                    evidence=f"Pattern '{pattern}' matched: {match.group(0)}",
                    remediation=f"Remove version numbers from static asset filenames. Keep {name} updated.",
                    module="qa/disclosure",
                ))

    except Exception:
        pass
    return findings

def _calculate_compliance_score(findings: list[Finding]) -> dict:
    total_checks = len(ASVS_CHECKS)
    critical = sum(1 for f in findings if f.severity == Severity.CRITICAL and "QA" in f.module)
    high     = sum(1 for f in findings if f.severity == Severity.HIGH     and "QA" in f.module)
    medium   = sum(1 for f in findings if f.severity == Severity.MEDIUM   and "QA" in f.module)

    failures = critical + high + medium
    score    = max(0, 100 - (critical * 20 + high * 10 + medium * 5))

    level = "ASVS Level 1" if score >= 80 else "ASVS Level 0 (Non-compliant)"

    return {
        "score":    score,
        "level":    level,
        "failures": failures,
        "critical": critical,
        "high":     high,
        "medium":   medium,
    }

async def run(config: ArgusConfig, result: ScanResult) -> ScanResult:
    target = result.target
    if not target.startswith("http"):
        target = f"https://{target}"

    async with httpx.AsyncClient(follow_redirects=True, verify=False) as client:
        tls_f, response_f, api_f, cache_f, disclosure_f = await asyncio.gather(
            _check_tls(target, client),
            _check_response_quality(target, client),
            _check_api_quality(target, client),
            _check_caching(target, client),
            _check_dependency_disclosure(target, client),
        )

    for f in [*tls_f, *response_f, *api_f, *cache_f, *disclosure_f]:
        result.add_finding(f)

    qa_findings = [f for f in result.findings if "qa" in f.module.lower()]
    compliance  = _calculate_compliance_score(qa_findings)
    result.metadata["qa_compliance"] = compliance

    result.add_finding(Finding(
        title=f"QA Compliance Score: {compliance['score']}/100 — {compliance['level']}",
        severity=Severity.CRITICAL if compliance['score'] < 50 else
                 Severity.HIGH if compliance['score'] < 70 else
                 Severity.MEDIUM if compliance['score'] < 85 else Severity.INFO,
        description=f"OWASP ASVS 4.0 + ISO 25010 compliance assessment:\n"
                    f"Score: {compliance['score']}/100\n"
                    f"Level: {compliance['level']}\n"
                    f"Critical failures: {compliance['critical']}\n"
                    f"High failures: {compliance['high']}\n"
                    f"Medium failures: {compliance['medium']}",
        module="qa/summary",
    ))

    return result
