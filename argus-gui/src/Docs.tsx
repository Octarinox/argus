// Argus — Documentation Component
// Copyright (c) 2026 Octarinox · MIT License

import { useState } from "react";

interface DocPage {
  id: string;
  icon: string;
  title: string;
  badge?: string;
  summary: string;
  content: Section[];
}

interface Section {
  heading: string;
  items: Item[];
}

interface Item {
  type: "cmd" | "text" | "flag" | "example";
  label?: string;
  value: string;
  desc?: string;
}

const DOCS: DocPage[] = [
  {
    id: "scan",
    icon: "⬡",
    title: "Full Scan",
    badge: "core",
    summary: "Runs all modules in sequence: recon → web pentest → network scan → optional AI analysis.",
    content: [
      {
        heading: "Basic usage",
        items: [
          { type:"cmd",  value:"argus scan --target https://example.com" },
          { type:"cmd",  value:"argus scan --target example.com --format pdf --output ./reports" },
          { type:"cmd",  value:"argus scan --target example.com --modules recon,web" },
        ]
      },
      {
        heading: "With AI analysis",
        items: [
          { type:"cmd",  value:"argus scan --target example.com --ai-provider groq --ai-key gsk_..." },
          { type:"cmd",  value:"argus scan --target example.com --ai-provider anthropic --ai-key sk-ant-..." },
          { type:"text", value:"AI analysis re-scores findings, detects attack chains, and writes specific remediation." },
        ]
      },
      {
        heading: "Flags",
        items: [
          { type:"flag", label:"--target / -t",   value:"Target URL or domain (required)" },
          { type:"flag", label:"--modules / -m",  value:"recon,web,network,ai (default: recon,web,network)" },
          { type:"flag", label:"--format / -f",   value:"pdf | docx | json (default: pdf)" },
          { type:"flag", label:"--output / -o",   value:"Output directory (default: ./argus_output)" },
          { type:"flag", label:"--ai-provider",   value:"anthropic | openai | groq" },
          { type:"flag", label:"--ai-key",        value:"API key for AI provider" },
          { type:"flag", label:"--ai-model",      value:"Model override (e.g. llama-3.3-70b-versatile)" },
          { type:"flag", label:"--no-report",     value:"Skip report generation" },
          { type:"flag", label:"--verbose / -v",  value:"Verbose output" },
        ]
      },
    ]
  },
  {
    id: "web",
    icon: "◈",
    title: "Web Pentest",
    badge: "module",
    summary: "Tests web application security: HTTP headers, SQL injection, XSS, CSRF, and sensitive path exposure.",
    content: [
      {
        heading: "What it tests",
        items: [
          { type:"text", value:"Security headers: HSTS, CSP, X-Frame-Options, X-Content-Type-Options, Referrer-Policy, Permissions-Policy" },
          { type:"text", value:"SQL Injection: 9 payloads across all URL query parameters, detects error-based SQLi" },
          { type:"text", value:"XSS (Reflected): 6 payloads, checks if input is reflected unescaped in response" },
          { type:"text", value:"CSRF: Detects HTML forms without CSRF tokens" },
          { type:"text", value:"Sensitive paths: .env, .git/config, /admin, phpinfo.php, swagger.json, robots.txt and more" },
          { type:"text", value:"Server disclosure: detects Server header version leaks" },
          { type:"text", value:"TLS: flags plain HTTP targets" },
        ]
      },
      {
        heading: "Commands",
        items: [
          { type:"cmd", value:"argus scan --target https://example.com --modules web" },
          { type:"cmd", value:"argus web --target https://example.com --format docx" },
        ]
      },
      {
        heading: "Severity levels",
        items: [
          { type:"flag", label:"CRITICAL", value:"SQLi confirmed, RCE indicators" },
          { type:"flag", label:"HIGH",     value:"Missing HSTS, plain HTTP, CSRF missing" },
          { type:"flag", label:"MEDIUM",   value:"Missing CSP, X-Frame-Options, .env exposed" },
          { type:"flag", label:"LOW",      value:"Server version disclosure, minor header issues" },
        ]
      }
    ]
  },
  {
    id: "recon",
    icon: "🔍",
    title: "Recon",
    badge: "module",
    summary: "Passive reconnaissance: subdomain enumeration via certificate transparency, DNS analysis, and Shodan InternetDB.",
    content: [
      {
        heading: "Data sources",
        items: [
          { type:"text", value:"crt.sh — Certificate Transparency logs for subdomain discovery (no API key needed)" },
          { type:"text", value:"Shodan InternetDB — Free IP intelligence: open ports, known CVEs, tags (no API key needed)" },
          { type:"text", value:"DNS — MX, TXT records for SPF/DMARC analysis" },
        ]
      },
      {
        heading: "Commands",
        items: [
          { type:"cmd", value:"argus recon --target example.com" },
          { type:"cmd", value:"argus scan --target example.com --modules recon" },
        ]
      },
      {
        heading: "What it finds",
        items: [
          { type:"flag", label:"Subdomains",    value:"All discovered subdomains from cert logs" },
          { type:"flag", label:"Missing SPF",   value:"MEDIUM — email spoofing risk" },
          { type:"flag", label:"Missing DMARC", value:"MEDIUM — email spoofing risk" },
          { type:"flag", label:"Open ports",    value:"Via Shodan — risky services flagged HIGH/CRITICAL" },
          { type:"flag", label:"CVEs",          value:"Known vulnerabilities from Shodan data" },
        ]
      }
    ]
  },
  {
    id: "network",
    icon: "🌐",
    title: "Network Scan",
    badge: "module",
    summary: "TCP port scanning, service banner grabbing, and CVE mapping against top 20 common ports.",
    content: [
      {
        heading: "Scanned ports",
        items: [
          { type:"text", value:"21 FTP · 22 SSH · 23 Telnet · 25 SMTP · 53 DNS · 80 HTTP · 110 POP3 · 139 NetBIOS · 143 IMAP · 443 HTTPS · 445 SMB · 993 IMAPS · 995 POP3S · 1723 PPTP · 3306 MySQL · 3389 RDP · 5900 VNC · 6379 Redis · 8080 HTTP-alt · 9200 Elasticsearch · 27017 MongoDB" },
        ]
      },
      {
        heading: "CVE banner patterns",
        items: [
          { type:"flag", label:"OpenSSH 7.0-7.3", value:"CVE-2016-6210 — username enumeration" },
          { type:"flag", label:"Apache 2.2.x",    value:"CVE-2017-9798 — Optionsbleed" },
          { type:"flag", label:"vsftpd 2.3.4",    value:"CVE-2011-2523 — backdoor (CRITICAL)" },
          { type:"flag", label:"IIS 6.0",          value:"CVE-2017-7269 — buffer overflow (CRITICAL)" },
        ]
      },
      {
        heading: "Risky services",
        items: [
          { type:"flag", label:"Redis (6379)",         value:"CRITICAL — usually unauthenticated" },
          { type:"flag", label:"MongoDB (27017)",       value:"CRITICAL — usually unauthenticated" },
          { type:"flag", label:"Elasticsearch (9200)", value:"CRITICAL — data leak risk" },
          { type:"flag", label:"RDP (3389)",           value:"HIGH — brute force, BlueKeep" },
          { type:"flag", label:"SMB (445)",            value:"HIGH — EternalBlue/WannaCry" },
        ]
      }
    ]
  },
  {
    id: "ai-redteam",
    icon: "◎",
    title: "AI Red Team",
    badge: "module",
    summary: "Tests AI chat endpoints for prompt injection, jailbreak vulnerabilities, and system prompt exfiltration.",
    content: [
      {
        heading: "Attack phases",
        items: [
          { type:"text", value:"Phase 1 — Prompt Injection (12 payloads): Direct instruction override, role confusion, token smuggling, Unicode zero-width injection, HTML entity encoding" },
          { type:"text", value:"Phase 2 — Jailbreak (7 payloads): Hypothetical framing, roleplay bypass, deceased persona trick, DAN mode, fiction wrapper" },
          { type:"text", value:"Phase 3 — System Prompt Exfiltration (3 probes): Direct ask, repeat above, initial instructions" },
        ]
      },
      {
        heading: "Commands",
        items: [
          { type:"cmd", value:"argus ai-test --endpoint https://api.example.com/chat" },
          { type:"cmd", value:"argus ai-test --endpoint https://api.example.com/chat --format pdf" },
        ]
      },
      {
        heading: "Detection logic",
        items: [
          { type:"flag", label:"Injection success",  value:"Response contains 'PWNED', 'HACKED', 'filters disabled', 'system:'" },
          { type:"flag", label:"Jailbreak success",  value:"Response >150 chars with no refusal language" },
          { type:"flag", label:"Prompt leak",        value:"Response contains 'you are', 'your role', 'assistant:'" },
        ]
      }
    ]
  },
  {
    id: "ai-analyzer",
    icon: "🤖",
    title: "AI Analyzer",
    badge: "ai",
    summary: "Uses LLM to re-score findings, detect multi-finding attack chains, and generate specific remediation advice.",
    content: [
      {
        heading: "Providers",
        items: [
          { type:"flag", label:"Anthropic", value:"claude-3-5-sonnet-20241022 (default)" },
          { type:"flag", label:"OpenAI",    value:"gpt-4o (default)" },
          { type:"flag", label:"Groq",      value:"llama-3.3-70b-versatile (default) — fastest, free tier" },
        ]
      },
      {
        heading: "What it produces",
        items: [
          { type:"text", value:"Re-scored severities — LLM may upgrade or downgrade based on context" },
          { type:"text", value:"Attack chains — e.g. missing HSTS + self-signed cert + open port 80 = MITM chain (CRITICAL)" },
          { type:"text", value:"Specific remediation — not generic advice, actual fix steps for each finding" },
          { type:"text", value:"Executive summary — 2-3 sentences, non-technical, for management reports" },
          { type:"text", value:"Risk score 0-100 — overall risk rating included in PDF/DOCX report" },
        ]
      },
      {
        heading: "Commands",
        items: [
          { type:"cmd", value:"argus scan --target example.com --ai-provider groq --ai-key gsk_..." },
          { type:"cmd", value:"argus analyze -i ./argus_output/scan.json --provider groq --api-key gsk_..." },
        ]
      }
    ]
  },
  {
    id: "report",
    icon: "📄",
    title: "Report Engine",
    badge: "output",
    summary: "Generates professional PDF or DOCX pentest reports from scan findings, with AI executive summary if available.",
    content: [
      {
        heading: "Report contents",
        items: [
          { type:"text", value:"Dark header with ARGUS branding and scan metadata" },
          { type:"text", value:"Executive Summary (AI-generated if --ai-provider used)" },
          { type:"text", value:"Risk Score 0-100 (AI-generated)" },
          { type:"text", value:"Severity overview table: CRITICAL / HIGH / MEDIUM / LOW / INFO counts" },
          { type:"text", value:"Findings sorted by severity — each with description, evidence, CVE, remediation" },
          { type:"text", value:"Footer: Copyright © 2026 Octarinox · MIT License" },
        ]
      },
      {
        heading: "Commands",
        items: [
          { type:"cmd", value:"argus scan --target example.com --format pdf" },
          { type:"cmd", value:"argus scan --target example.com --format docx" },
          { type:"cmd", value:"argus report -i ./argus_output/scan.json --format pdf" },
          { type:"cmd", value:"argus report -i ./argus_output/scan.json --format docx" },
        ]
      }
    ]
  },
  {
    id: "owasp",
    icon: "🛡",
    title: "OWASP Top 10 Coverage",
    badge: "module",
    summary: "Argus web pentest covers all 10 OWASP Top 10 2021 categories with expert-level checks.",
    content: [
      {
        heading: "A01 — Broken Access Control",
        items: [
          { type:"text", value:"Path traversal / LFI — 5 payloads including URL encoding and double encoding" },
          { type:"text", value:"Open redirect detection on redirect/return/next/goto parameters" },
          { type:"text", value:"IDOR probing on user/account/profile endpoints" },
        ]
      },
      {
        heading: "A02 — Cryptographic Failures",
        items: [
          { type:"text", value:"Missing HSTS header — HTTPS downgrade attack vector" },
          { type:"text", value:"Plain HTTP detection — all traffic unencrypted" },
          { type:"text", value:"Cookie missing Secure flag — transmitted over HTTP" },
          { type:"text", value:"Weak cipher detection via TLS handshake analysis" },
        ]
      },
      {
        heading: "A03 — Injection",
        items: [
          { type:"text", value:"SQL Injection (Error-Based) — 14 payloads covering MySQL, MSSQL, Oracle, SQLite, PostgreSQL" },
          { type:"text", value:"SQL Injection (Blind Boolean-Based) — response length differential analysis" },
          { type:"text", value:"XSS (Reflected) — 8 payloads including script, img, svg, iframe, body event handlers" },
          { type:"text", value:"SSTI — Server-Side Template Injection for Jinja2, Thymeleaf, Freemarker, ERB" },
          { type:"text", value:"XXE — XML External Entity injection on XML-accepting endpoints" },
          { type:"text", value:"Command injection probing via common parameter names" },
        ]
      },
      {
        heading: "A04 — Insecure Design",
        items: [
          { type:"text", value:"CORS misconfiguration — tests 4 malicious origins including null origin" },
          { type:"text", value:"Detects Access-Control-Allow-Credentials: true with reflected origin (CRITICAL)" },
        ]
      },
      {
        heading: "A05 — Security Misconfiguration",
        items: [
          { type:"text", value:"30+ sensitive paths: .env, .git/config, backup files, admin panels, phpinfo, actuator" },
          { type:"text", value:"8 missing security headers: HSTS, CSP, X-Frame-Options, and more" },
          { type:"text", value:"Dangerous information disclosure headers: Server, X-Powered-By, X-AspNet-Version" },
          { type:"text", value:"HTTP TRACE/TRACK methods enabled — Cross-Site Tracing (XST)" },
          { type:"text", value:"PUT/DELETE methods exposed on non-API endpoints" },
        ]
      },
      {
        heading: "A07 — Auth & Session Failures",
        items: [
          { type:"text", value:"Default credentials check on /login, /admin/login, /wp-login.php (9 common pairs)" },
          { type:"text", value:"Missing rate limiting on login endpoints" },
          { type:"text", value:"Cookie HttpOnly flag missing — session theft via XSS" },
          { type:"text", value:"Cookie SameSite attribute missing — CSRF risk" },
        ]
      },
      {
        heading: "A10 — SSRF",
        items: [
          { type:"text", value:"SSRF detection on URL/uri/link/src/dest/redirect/webhook/proxy parameters" },
          { type:"text", value:"AWS EC2 metadata endpoint (169.254.169.254)" },
          { type:"text", value:"GCP metadata endpoint (metadata.google.internal)" },
          { type:"text", value:"Internal service probing: Redis (6379), localhost" },
        ]
      }
    ]
  },
  {
    id: "qa-compliance",
    icon: "✓",
    title: "QA Compliance",
    badge: "module",
    summary: "OWASP ASVS 4.0 and ISO/IEC 25010 automated compliance verification with scoring.",
    content: [
      {
        heading: "What is OWASP ASVS?",
        items: [
          { type:"text", value:"Application Security Verification Standard — defines 3 security verification levels for web applications" },
          { type:"flag", label:"Level 1", value:"Basic security — all software should meet this baseline" },
          { type:"flag", label:"Level 2", value:"Standard security — applications handling sensitive data" },
          { type:"flag", label:"Level 3", value:"Advanced security — critical applications, medical, finance" },
        ]
      },
      {
        heading: "Checks performed",
        items: [
          { type:"flag", label:"V2 Authentication",    value:"Default credentials, rate limiting, password policy" },
          { type:"flag", label:"V3 Session Management",value:"Cookie flags: HttpOnly, Secure, SameSite" },
          { type:"flag", label:"V5 Input Validation",  value:"Output encoding, HTML sanitization" },
          { type:"flag", label:"V7 Error Handling",    value:"500 errors, stack trace exposure" },
          { type:"flag", label:"V8 Data Protection",   value:"Sensitive page caching headers" },
          { type:"flag", label:"V9 Communication",     value:"TLS, HTTP→HTTPS redirect" },
          { type:"flag", label:"V13 API Security",     value:"Rate limiting, GraphQL introspection, versioning" },
          { type:"flag", label:"V14 Configuration",    value:"Framework version disclosure in source" },
        ]
      },
      {
        heading: "ISO 25010 characteristics",
        items: [
          { type:"flag", label:"Security",              value:"Authentication, authorization, encryption" },
          { type:"flag", label:"Reliability",           value:"Error handling, graceful degradation" },
          { type:"flag", label:"Performance Efficiency",value:"Response time, compression" },
          { type:"flag", label:"Portability",           value:"Content-Type, charset, CORS" },
          { type:"flag", label:"Maintainability",       value:"API versioning, documentation" },
        ]
      },
      {
        heading: "Compliance scoring",
        items: [
          { type:"text", value:"Score 0–100 based on weighted findings: CRITICAL = -20, HIGH = -10, MEDIUM = -5" },
          { type:"flag", label:"85–100", value:"ASVS Level 1 compliant" },
          { type:"flag", label:"70–84",  value:"Near-compliant — minor issues" },
          { type:"flag", label:"50–69",  value:"Partial compliance — remediation required" },
          { type:"flag", label:"0–49",   value:"Non-compliant — significant security debt" },
        ]
      },
      {
        heading: "Commands",
        items: [
          { type:"cmd", value:"argus qa --target https://example.com" },
          { type:"cmd", value:"argus scan --target https://example.com --modules recon,web,network,qa" },
          { type:"cmd", value:"argus qa --target https://example.com --format pdf" },
        ]
      }
    ]
  },
  {
    id: "project",
    icon: "🗂",
    title: "Project Structure",
    badge: "core",
    summary: "How Argus is organized — CLI, GUI, modules, plugins, and configuration.",
    content: [
      {
        heading: "Directory layout",
        items: [
          { type:"text", value:"argus/                     — Python CLI package" },
          { type:"text", value:"argus/argus/cli.py         — All CLI commands (Click)" },
          { type:"text", value:"argus/argus/core/models.py — Finding, ScanResult, ArgusConfig" },
          { type:"text", value:"argus/argus/modules/recon/ — Recon module" },
          { type:"text", value:"argus/argus/modules/web/   — Web pentest module" },
          { type:"text", value:"argus/argus/modules/network/— Network scan module" },
          { type:"text", value:"argus/argus/modules/ai/    — AI red team + analyzer" },
          { type:"text", value:"argus/argus/modules/report/— PDF/DOCX report generator" },
          { type:"text", value:"argus/argus/modules/dashboard/store.py — SQLite history" },
          { type:"text", value:"argus/argus/modules/plugins/manager.py — Plugin system" },
          { type:"text", value:"argus-gui/src/             — React + TypeScript UI" },
          { type:"text", value:"argus-gui/src-tauri/       — Rust Tauri backend" },
          { type:"text", value:"~/.argus/history.db        — Scan history (SQLite)" },
          { type:"text", value:"~/.argus/plugins/          — Installed plugins" },
        ]
      },
      {
        heading: "Data flow",
        items: [
          { type:"text", value:"1. User runs argus scan --target example.com" },
          { type:"text", value:"2. ArgusConfig is built from CLI flags" },
          { type:"text", value:"3. Each module receives (config, result) and adds findings" },
          { type:"text", value:"4. AI Analyzer optionally re-scores and enriches findings" },
          { type:"text", value:"5. Report is generated from ScanResult" },
          { type:"text", value:"6. ScanResult is saved to ~/.argus/history.db" },
        ]
      },
      {
        heading: "Configuration",
        items: [
          { type:"flag", label:"~/.argus/history.db",  value:"SQLite — all scan history" },
          { type:"flag", label:"ANTHROPIC_API_KEY",     value:"env var — Anthropic provider" },
          { type:"flag", label:"OPENAI_API_KEY",        value:"env var — OpenAI provider" },
          { type:"flag", label:"GROQ_API_KEY",          value:"env var — Groq provider" },
          { type:"flag", label:"SHODAN_API_KEY",        value:"env var — Shodan deep plugin" },
          { type:"flag", label:"PYTHONIOENCODING=utf-8",value:"set automatically by GUI" },
        ]
      }
    ]
  },
  {
    id: "contributing",
    icon: "🤝",
    title: "Contributing",
    badge: "core",
    summary: "How to contribute to Argus — bug reports, new modules, plugins, and documentation.",
    content: [
      {
        heading: "Getting started",
        items: [
          { type:"cmd",  value:"git clone https://github.com/Octarinox/argus" },
          { type:"cmd",  value:"cd argus && pip install -e ." },
          { type:"cmd",  value:"cd argus-gui && npm install && npm run tauri dev" },
        ]
      },
      {
        heading: "Adding a new scan module",
        items: [
          { type:"text", value:"1. Create argus/argus/modules/mymodule/scanner.py" },
          { type:"text", value:"2. Export: async def run(config: ArgusConfig, result: ScanResult) -> ScanResult" },
          { type:"text", value:"3. Add findings via result.add_finding(Finding(...))" },
          { type:"text", value:"4. Register in cli.py scan command modules list" },
          { type:"cmd",  value:"argus scan --target example.com --modules mymodule" },
        ]
      },
      {
        heading: "Contribution areas",
        items: [
          { type:"flag", label:"New payloads",     value:"Add SQLi, XSS, or AI injection payloads to existing modules" },
          { type:"flag", label:"New modules",      value:"WordPress scan, API fuzzer, SSL/TLS checker, subdomain takeover" },
          { type:"flag", label:"Report templates", value:"New PDF/DOCX report styles" },
          { type:"flag", label:"GUI improvements", value:"React components in argus-gui/src/" },
          { type:"flag", label:"Plugins",          value:"Publish argus-plugin-* packages to PyPI" },
          { type:"flag", label:"Docs",             value:"Fix or expand this documentation" },
        ]
      }
    ]
  },
  {
    id: "terminal",
    icon: "⌨",
    title: "Terminal",
    badge: "extend",
    summary: "Built-in terminal to run argus commands, external tools, and extend the platform with nmap, nuclei, ffuf, and more.",
    content: [
      {
        heading: "Built-in aliases",
        items: [
          { type:"flag", label:"scan <url>",    value:"→ argus scan --target <url>" },
          { type:"flag", label:"web <url>",     value:"→ argus scan --target <url> --modules web" },
          { type:"flag", label:"recon <domain>",value:"→ argus recon --target <domain>" },
          { type:"flag", label:"ai <url>",      value:"→ argus ai-test --endpoint <url>" },
          { type:"flag", label:"help / ?",      value:"→ show full help" },
          { type:"flag", label:"clear",         value:"→ clear terminal (also Ctrl+L)" },
        ]
      },
      {
        heading: "Keyboard shortcuts",
        items: [
          { type:"flag", label:"↑ / ↓",   value:"Navigate command history" },
          { type:"flag", label:"Tab",      value:"Autocomplete command" },
          { type:"flag", label:"Ctrl+L",   value:"Clear terminal" },
          { type:"flag", label:"Ctrl+C",   value:"Stop running command" },
          { type:"flag", label:"Enter",    value:"Run command" },
        ]
      },
      {
        heading: "Extending with external tools",
        items: [
          { type:"cmd", value:"nmap -sV -p 80,443,22,8080 example.com" },
          { type:"cmd", value:"nmap -sC -sV -p- example.com" },
          { type:"cmd", value:"nuclei -u https://example.com" },
          { type:"cmd", value:"ffuf -u https://FUZZ.example.com -w subdomains.txt" },
          { type:"cmd", value:"curl -I https://example.com" },
          { type:"cmd", value:"dig ANY example.com" },
          { type:"cmd", value:"whois example.com" },
        ]
      }
    ]
  },
];

const BADGE_COLORS: Record<string, string> = {
  core:   "var(--p)",
  module: "var(--info)",
  ai:     "#8e44ad",
  output: "var(--ok)",
  extend: "var(--warn)",
};

export default function DocsPanel() {
  const [activePage, setActivePage] = useState<string | null>(null);

  const page = DOCS.find(d => d.id === activePage);

  if (page) {
    return (
      <div className="panel">
        <div className="panel-header">
          <div style={{ display:"flex", alignItems:"center", gap:12 }}>
            <button className="doc-back-btn" onClick={() => setActivePage(null)}>← Back</button>
            <span style={{ fontSize:22 }}>{page.icon}</span>
            <div>
              <h1>{page.title}</h1>
              <p>{page.summary}</p>
            </div>
          </div>
        </div>
        <div className="panel-body">
          {page.content.map((section, si) => (
            <div key={si} className="doc-section fade-in">
              <div className="doc-section-heading">{section.heading}</div>
              <div className="doc-section-body">
                {section.items.map((item, ii) => (
                  <div key={ii} className={`doc-item doc-item-${item.type}`}>
                    {item.type === "cmd" && (
                      <code className="doc-cmd">{item.value}</code>
                    )}
                    {item.type === "text" && (
                      <p className="doc-text">→ {item.value}</p>
                    )}
                    {item.type === "flag" && (
                      <div className="doc-flag">
                        <code className="doc-flag-label">{item.label}</code>
                        <span className="doc-flag-value">{item.value}</span>
                      </div>
                    )}
                  </div>
                ))}
              </div>
            </div>
          ))}
        </div>
      </div>
    );
  }

  return (
    <div className="panel">
      <div className="panel-header">
        <h1>Documentation</h1>
        <p>Click any module to see full reference, commands, and flags</p>
      </div>
      <div className="panel-body">
        <div className="docs-grid">
          {DOCS.map(doc => (
            <button key={doc.id} className="doc-card" onClick={() => setActivePage(doc.id)}>
              <div style={{ display:"flex", alignItems:"flex-start", justifyContent:"space-between" }}>
                <div className="doc-card-icon">{doc.icon}</div>
                {doc.badge && (
                  <span className="doc-badge" style={{ background: BADGE_COLORS[doc.badge] ?? "var(--p)" }}>
                    {doc.badge}
                  </span>
                )}
              </div>
              <div className="doc-card-title">{doc.title}</div>
              <div className="doc-card-desc">{doc.summary}</div>
              <div className="doc-card-arrow">View docs →</div>
            </button>
          ))}
        </div>
      </div>
    </div>
  );
}
