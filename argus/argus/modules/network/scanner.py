from __future__ import annotations
import asyncio
import socket
from typing import Optional

from argus.core.models import ArgusConfig, Finding, ScanResult, Severity

TOP_PORTS = [
    21, 22, 23, 25, 53, 80, 110, 111, 135, 139, 143,
    443, 445, 993, 995, 1723, 3306, 3389, 5900, 8080, 8443,
]

RISKY_PORTS = {
    21:   ("FTP",         Severity.MEDIUM, "FTP transmits credentials in plaintext"),
    23:   ("Telnet",      Severity.HIGH,   "Telnet is unencrypted — replace with SSH"),
    25:   ("SMTP",        Severity.LOW,    "Open SMTP may be used for spam relay"),
    135:  ("RPC",         Severity.MEDIUM, "RPC endpoint mapper exposed"),
    139:  ("NetBIOS",     Severity.MEDIUM, "NetBIOS session service exposed"),
    445:  ("SMB",         Severity.HIGH,   "SMB exposed — EternalBlue/WannaCry risk"),
    1433: ("MSSQL",       Severity.HIGH,   "MS SQL Server directly exposed"),
    3306: ("MySQL",       Severity.HIGH,   "MySQL directly exposed to network"),
    3389: ("RDP",         Severity.HIGH,   "RDP exposed — brute force and BlueKeep risk"),
    5900: ("VNC",         Severity.HIGH,   "VNC exposed — remote access without VPN"),
    6379: ("Redis",       Severity.CRITICAL,"Redis exposed — often unauthenticated"),
    27017:("MongoDB",     Severity.CRITICAL,"MongoDB exposed — often unauthenticated"),
    9200: ("Elasticsearch",Severity.CRITICAL,"Elasticsearch exposed — data leak risk"),
}

BANNER_CVE_PATTERNS = [
    (r"OpenSSH_7\.[0-3]",   "CVE-2016-6210", Severity.HIGH,   "OpenSSH username enumeration"),
    (r"Apache/2\.2\.",       "CVE-2017-9798", Severity.HIGH,   "Apache Optionsbleed"),
    (r"vsftpd 2\.3\.4",      "CVE-2011-2523", Severity.CRITICAL,"vsftpd backdoor"),
    (r"ProFTPD 1\.3\.3",     "CVE-2010-4221", Severity.HIGH,   "ProFTPD remote code execution"),
    (r"Microsoft-IIS/6\.0",  "CVE-2017-7269", Severity.CRITICAL,"IIS 6.0 buffer overflow"),
]

async def _tcp_connect(host: str, port: int, timeout: float = 2.0) -> bool:
    try:
        _, writer = await asyncio.wait_for(
            asyncio.open_connection(host, port), timeout=timeout
        )
        writer.close()
        await writer.wait_closed()
        return True
    except Exception:
        return False

async def _grab_banner(host: str, port: int, timeout: float = 3.0) -> Optional[str]:
    try:
        reader, writer = await asyncio.wait_for(
            asyncio.open_connection(host, port), timeout=timeout
        )
        probe = b"HEAD / HTTP/1.0\r\n\r\n" if port in (80, 8080, 8443, 443) else b"\r\n"
        writer.write(probe)
        await writer.drain()
        banner = await asyncio.wait_for(reader.read(512), timeout=timeout)
        writer.close()
        await writer.wait_closed()
        return banner.decode("utf-8", errors="replace").strip()
    except Exception:
        return None

async def _scan_port(host: str, port: int) -> tuple[int, bool, Optional[str]]:
    open_ = await _tcp_connect(host, port)
    banner = None
    if open_:
        banner = await _grab_banner(host, port)
    return port, open_, banner

def _analyze_banner(port: int, banner: str) -> list[Finding]:
    import re
    findings = []
    for pattern, cve, severity, description in BANNER_CVE_PATTERNS:
        if re.search(pattern, banner, re.IGNORECASE):
            findings.append(Finding(
                title=f"Vulnerable service on port {port}: {description}",
                severity=severity,
                description=f"Banner matched pattern for {cve}: {description}",
                evidence=f"Port {port} banner: {banner[:200]}",
                cve=cve,
                remediation="Update the service to the latest patched version",
                module="network",
            ))
    return findings

async def run(config: ArgusConfig, result: ScanResult) -> ScanResult:
    host = result.target.replace("https://", "").replace("http://", "").split("/")[0]

    try:
        ip = socket.gethostbyname(host)
    except socket.gaierror:
        result.add_finding(Finding(
            title="DNS resolution failed",
            severity=Severity.INFO,
            description=f"Could not resolve {host}",
            module="network",
        ))
        return result

    result.metadata.setdefault("network", {})["ip"] = ip

    tasks = [_scan_port(ip, port) for port in TOP_PORTS]
    scan_results = await asyncio.gather(*tasks)

    open_ports = []
    for port, is_open, banner in scan_results:
        if not is_open:
            continue
        open_ports.append(port)

        if port in RISKY_PORTS:
            service, severity, description = RISKY_PORTS[port]
            result.add_finding(Finding(
                title=f"Risky port open: {port}/{service}",
                severity=severity,
                description=description,
                evidence=f"TCP {ip}:{port} — open",
                remediation=f"Firewall port {port} or disable {service} if not needed",
                module="network",
            ))

        if banner:
            for f in _analyze_banner(port, banner):
                result.add_finding(f)

    result.metadata["network"]["open_ports"] = open_ports

    if open_ports:
        result.add_finding(Finding(
            title=f"Open ports detected: {open_ports}",
            severity=Severity.INFO,
            description=f"Host {ip} has {len(open_ports)} open ports from top-{len(TOP_PORTS)} scan",
            module="network",
        ))

    return result
