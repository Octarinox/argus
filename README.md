# Argus 👁️

**Open Source Security & QA Platform**

Recon · OWASP Web Pentest · Network Scan · AI Red Teaming · QA Compliance · Reports

> Built by [Octarinox](https://github.com/Octarinox/Octar-Lab) · MIT License · © 2026

[![Version](https://img.shields.io/badge/version-5.0.0-9B59B6)](https://github.com/Octarinox/argus/releases)
[![License](https://img.shields.io/badge/license-MIT-green)](LICENSE)
[![Python](https://img.shields.io/badge/python-3.10+-blue)](https://python.org)
[![OctaLab](https://img.shields.io/badge/OctaLab-Octarinox-9B59B6)](https://github.com/Octarinox/Octar-Lab)

---

## Features

| Module | Description |
|--------|-------------|
| **Recon** | Subdomain enum (crt.sh), DNS/SPF/DMARC, Shodan InternetDB |
| **Web Pentest** | OWASP Top 10 2021 — SQLi, XSS, SSTI, XXE, SSRF, CORS, headers, paths |
| **Network Scan** | Top-20 port scan, banner grab, CVE mapping |
| **AI Red Team** | 19 prompt injection & jailbreak payloads |
| **AI Analyzer** | LLM finding re-scoring, attack chains (Anthropic/OpenAI/Groq) |
| **QA Compliance** | OWASP ASVS 4.0 + ISO 25010 — score 0–100 |
| **Dashboard** | Scan history, statistics, re-run |
| **Plugin System** | Community modules, GitHub URL install |
| **Desktop GUI** | Tauri + React, dark purple theme |

---

## Quick Start

```bash
# Install CLI
pip install argus-sec

# Full scan
argus scan --target https://example.com --format pdf

# QA compliance
argus qa --target https://example.com

# AI red team
argus ai-test --endpoint https://api.example.com/chat
```

## Desktop GUI

```bash
git clone https://github.com/Octarinox/argus
cd argus/argus-gui
npm install
npm run tauri dev
```

## CLI Reference

```bash
argus scan    --target <url> [--modules recon,web,network,ai,qa] [--format pdf|docx|json]
argus web     --target <url>
argus recon   --target <domain>
argus network --target <url>
argus qa      --target <url>
argus ai-test --endpoint <url>
argus analyze -i scan.json --provider groq --api-key gsk_...
argus report  -i scan.json --format pdf
argus history [--limit 50]
argus plugin  list | install <name> | remove <name>
argus suite   create <name> | list | add-test <id> <name> | run <id> --target <url>
argus mock    list | start | seed
```

## OWASP Top 10 Coverage

| Category | Checks |
|----------|--------|
| A01 Broken Access Control | Path traversal, open redirect, IDOR |
| A02 Cryptographic Failures | HSTS, TLS, cookie Secure flag |
| A03 Injection | SQLi (error+blind), XSS, SSTI, XXE, command injection |
| A04 Insecure Design | CORS misconfiguration |
| A05 Security Misconfiguration | 30+ sensitive paths, 8 security headers, HTTP methods |
| A07 Auth Failures | Default credentials, rate limiting, cookie HttpOnly/SameSite |
| A10 SSRF | AWS/GCP metadata, internal service probing |

## Plugin Development

```python
# argus_plugin_myplugin/__init__.py
from argus.core.models import Finding, Severity

async def run(config, result):
    result.add_finding(Finding(
        title="Custom finding",
        severity=Severity.HIGH,
        description="Found by my plugin",
        module="myplugin",
    ))
    return result
```

Publish as `argus-plugin-<name>` on PyPI and submit a PR to add to registry.

## Build Standalone .exe

```bash
# Windows
build_exe.bat

# Output: argus-gui/src-tauri/target/release/bundle/
```

## License

MIT License — Copyright © 2026 Octarinox

Part of [OctaLab](https://github.com/Octarinox/Octar-Lab) — Octarinox open source tools.
