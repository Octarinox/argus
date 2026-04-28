# Argus 👁️

**Open Source Security Platform** — Recon · Web Pentest · Network Scan · AI Red Teaming · Report Generation

> Built by [Octarinox](https://octarinox.ge) | MIT License | © 2026

## Install
```bash
pip install argus-sec
```

## Quick Start
```bash
argus scan --target example.com
argus web --target https://example.com
argus ai-test --endpoint https://api.example.com/chat
argus report --format pdf
```

## Modules
| Module | Description |
|--------|-------------|
| `recon` | Subdomain enum, DNS, Shodan, crt.sh |
| `web` | SQLi, XSS, CSRF, header audit, fuzzing |
| `network` | Port scan, banner grab, CVE mapping |
| `ai` | Prompt injection, jailbreak testing |
| `monitor` | Scheduled rescans, diff alerts |
| `report` | PDF/DOCX report generation |

## License
MIT License — Copyright © 2026 Octarinox (შპს ოქტარინოქსი · ID: 400374858)
