from __future__ import annotations
import asyncio
import json
import socket
import subprocess
from typing import Optional

import httpx
import dns.resolver

from argus.core.models import ArgusConfig, Finding, ScanResult, Severity

async def _crtsh_subdomains(domain: str, client: httpx.AsyncClient) -> list[str]:
    try:
        r = await client.get(
            f"https://crt.sh/?q=%.{domain}&output=json", timeout=15
        )
        data = r.json()
        subs = set()
        for entry in data:
            name = entry.get("name_value", "")
            for sub in name.splitlines():
                sub = sub.strip().lstrip("*.")
                if sub.endswith(domain):
                    subs.add(sub)
        return sorted(subs)
    except Exception:
        return []

async def _dns_resolve(host: str) -> Optional[str]:
    try:
        loop = asyncio.get_event_loop()
        result = await loop.run_in_executor(None, socket.gethostbyname, host)
        return result
    except Exception:
        return None

async def _check_shodan(domain: str, client: httpx.AsyncClient) -> list[dict]:
    ip = await _dns_resolve(domain)
    if not ip:
        return []
    try:
        r = await client.get(f"https://internetdb.shodan.io/{ip}", timeout=10)
        if r.status_code == 200:
            return [r.json()]
    except Exception:
        pass
    return []

async def _check_mx(domain: str) -> list[str]:
    records = []
    try:
        resolver = dns.resolver.Resolver()
        resolver.timeout = 5
        answers = resolver.resolve(domain, "MX")
        for rdata in answers:
            records.append(str(rdata.exchange))
    except Exception:
        pass
    return records

async def _check_txt(domain: str) -> list[str]:
    records = []
    try:
        resolver = dns.resolver.Resolver()
        resolver.timeout = 5
        answers = resolver.resolve(domain, "TXT")
        for rdata in answers:
            records.append(str(rdata))
    except Exception:
        pass
    return records

def _analyze_txt_records(txt_records: list[str]) -> list[Finding]:
    findings = []
    has_spf = any("v=spf1" in r for r in txt_records)
    has_dmarc = any("v=DMARC1" in r for r in txt_records)

    if not has_spf:
        findings.append(Finding(
            title="Missing SPF record",
            severity=Severity.MEDIUM,
            description="No SPF TXT record found. Domain is vulnerable to email spoofing.",
            remediation='Add TXT record: "v=spf1 include:_spf.google.com ~all"',
            module="recon",
        ))
    if not has_dmarc:
        findings.append(Finding(
            title="Missing DMARC record",
            severity=Severity.MEDIUM,
            description="No DMARC policy found. Attackers can spoof emails from this domain.",
            remediation='Add TXT record on _dmarc.<domain>: "v=DMARC1; p=reject; rua=mailto:dmarc@<domain>"',
            module="recon",
        ))
    return findings

def _analyze_shodan(shodan_data: list[dict], domain: str) -> list[Finding]:
    findings = []
    for entry in shodan_data:
        ports = entry.get("ports", [])
        vulns = entry.get("vulns", [])
        tags  = entry.get("tags", [])

        if ports:
            risky = [p for p in ports if p not in (80, 443, 22)]
            if risky:
                findings.append(Finding(
                    title=f"Exposed non-standard ports: {risky}",
                    severity=Severity.LOW,
                    description=f"Shodan found open ports {risky} on {domain}. Verify these are intentional.",
                    module="recon",
                ))

        for cve in vulns:
            findings.append(Finding(
                title=f"Known vulnerability: {cve}",
                severity=Severity.HIGH,
                description=f"Shodan reports {cve} on {domain}. Patch immediately.",
                cve=cve,
                module="recon",
            ))

        if "self-signed" in tags:
            findings.append(Finding(
                title="Self-signed SSL certificate detected",
                severity=Severity.LOW,
                description="Shodan detected a self-signed certificate — potential MITM risk.",
                module="recon",
            ))
    return findings

async def run(config: ArgusConfig, result: ScanResult) -> ScanResult:
    domain = result.target.replace("https://", "").replace("http://", "").split("/")[0]

    async with httpx.AsyncClient(follow_redirects=True) as client:
        subdomains, shodan_data, mx_records, txt_records = await asyncio.gather(
            _crtsh_subdomains(domain, client),
            _check_shodan(domain, client),
            _check_mx(domain),
            _check_txt(domain),
        )

    result.metadata["recon"] = {
        "subdomains": subdomains,
        "mx_records": mx_records,
        "txt_records": txt_records,
        "shodan":     shodan_data,
    }

    if subdomains:
        result.add_finding(Finding(
            title=f"Found {len(subdomains)} subdomains",
            severity=Severity.INFO,
            description=f"Subdomains: {', '.join(subdomains[:20])}{'...' if len(subdomains) > 20 else ''}",
            module="recon",
        ))

    for f in _analyze_txt_records(txt_records):
        result.add_finding(f)

    for f in _analyze_shodan(shodan_data, domain):
        result.add_finding(f)

    return result
