from __future__ import annotations
import os
from datetime import datetime
from pathlib import Path

from argus.core.models import ScanResult, Severity

SEVERITY_ORDER = [Severity.CRITICAL, Severity.HIGH, Severity.MEDIUM, Severity.LOW, Severity.INFO]
COPYRIGHT = "Copyright © 2026 Octarinox  ·  MIT License  ·  argus.octarinox.com"

def _severity_color_hex(s: Severity) -> str:
    return {
        Severity.CRITICAL: "#c0392b",
        Severity.HIGH:     "#e67e22",
        Severity.MEDIUM:   "#d4ac0d",
        Severity.LOW:      "#2980b9",
        Severity.INFO:     "#7f8c8d",
    }[s]


FINDING_EXPLANATIONS = {
    "Strict-Transport-Security": {
        "what": "HTTP Strict Transport Security (HSTS) instructs browsers to only connect to this server over HTTPS. Without it, an attacker positioned between the user and the server can intercept the connection before HTTPS is established and downgrade it to unencrypted HTTP (SSL stripping attack).",
        "impact": "An attacker on the same network (public Wi-Fi, corporate network, or via DNS poisoning) can silently intercept all traffic including session cookies, credentials, and sensitive data. The user sees no browser warning.",
        "solution": "Add to all HTTPS responses: Strict-Transport-Security: max-age=31536000; includeSubDomains; preload\nSubmit your domain to hstspreload.org.",
    },
    "Content-Security-Policy": {
        "what": "Content Security Policy is a browser mechanism restricting which scripts, styles, and resources a page can load. Without it, any injected script — from XSS or a compromised third-party — executes without restriction.",
        "impact": "Any XSS vulnerability in the application can be exploited to steal cookies, capture keystrokes, redirect to phishing pages, or perform actions on behalf of the user. CSP is the last line of defense against XSS exploitation.",
        "solution": "Add: Content-Security-Policy: default-src 'self'; script-src 'self'; object-src 'none'; base-uri 'none'\nExpand gradually. Use report-uri to monitor violations in production.",
    },
    "SQL Injection": {
        "what": "SQL Injection occurs when user input is incorporated into a database query without parameterization. The attacker injects SQL syntax that changes the query logic, bypassing security controls or extracting data.",
        "impact": "Full database compromise: all credentials, PII, payment data. Authentication bypass. Data modification or deletion. In some configurations: OS command execution and server file read. This is consistently CVSS 9.8 — the highest possible severity.",
        "solution": "Use parameterized queries for every database operation without exception:\n  cursor.execute('SELECT * FROM users WHERE id = %s', (user_id,))\nNever use string concatenation to build SQL. Apply least-privilege DB permissions. Use an ORM.",
    },
    "Reflected XSS": {
        "what": "Cross-Site Scripting occurs when user input is included in the HTTP response without encoding. An attacker crafts a URL with a malicious payload that executes in the victim's browser when clicked.",
        "impact": "Session cookie theft leading to account takeover. Credential harvesting via fake login forms. Keylogging. Unauthorized actions (purchases, transfers, data changes). Malware distribution. The impact is amplified in admin interfaces where victim accounts have elevated privileges.",
        "solution": "Encode all user data before HTML output using context-appropriate encoding. Use frameworks that auto-escape (React, Vue, Angular). Implement a strict Content-Security-Policy. Never use innerHTML with user data.",
    },
    "Sensitive file exposed": {
        "what": "Configuration and backup files are accessible via direct HTTP requests. These files contain secrets and infrastructure details that were never meant to be public.",
        "impact": ".env files yield database passwords, cloud credentials, and API keys — direct backend access. .git directories allow reconstruction of the entire codebase, exposing business logic and additional vulnerabilities. Backup SQL files contain the full database. Exploitation requires zero skill: just a browser.",
        "solution": "Configure the web server to deny access to dotfiles, .git, backup archives, and config files. In nginx: add location ~ /\\. { deny all; } In Apache: add appropriate deny rules. Audit web root contents and remove anything not meant to be served.",
    },
    "CORS": {
        "what": "CORS misconfiguration allows unauthorized websites to make authenticated cross-origin API requests. When the server reflects arbitrary origins with credentials allowed, any website can silently call the API on behalf of a logged-in user.",
        "impact": "An attacker's page can read the victim's account data, perform privileged actions, and exfiltrate information — all invisibly while the user visits a malicious site. This bypasses same-origin policy entirely and works against JSON APIs that rely on browser security.",
        "solution": "Explicitly whitelist allowed origins. Never reflect the Origin header directly. Code example:\n  allowed = ['https://app.example.com']\n  if origin in allowed:\n      response.headers['Access-Control-Allow-Origin'] = origin",
    },
    "SSRF": {
        "what": "Server-Side Request Forgery allows an attacker to make the server fetch arbitrary URLs, including internal services not reachable from the internet and cloud provider metadata endpoints.",
        "impact": "On AWS/GCP/Azure, SSRF against the metadata endpoint (169.254.169.254) retrieves IAM/service account credentials, often with administrative permissions. Internally, SSRF reaches databases, Redis, admin interfaces, and services behind firewalls. Cloud credential theft typically leads to full infrastructure compromise.",
        "solution": "Validate all server-side URL inputs against a strict whitelist of allowed domains. Block RFC-1918 addresses and link-local ranges at the network level. Disable HTTP redirects in outbound HTTP clients. Apply IMDSv2 (token-required) on cloud instances.",
    },
    "CSRF": {
        "what": "Cross-Site Request Forgery tricks a logged-in user's browser into submitting requests to the application. Because browsers include cookies automatically, the server cannot distinguish legitimate requests from forged ones.",
        "impact": "Any action the victim can perform — password change, email change, fund transfer, account deletion, data modification — can be triggered by an attacker simply by loading a malicious page or image. Impact scales with the victim's privilege level.",
        "solution": "Implement CSRF tokens: generate a unique unpredictable value per session, include in all state-changing forms, validate server-side before processing. Add SameSite=Strict to session cookies as a defense-in-depth measure.",
    },
    "Path Traversal": {
        "what": "Directory traversal / Local File Inclusion occurs when file paths are constructed from user input without canonicalization, allowing access to files outside the intended directory using sequences like ../../",
        "impact": "Read of /etc/passwd, /etc/shadow, application config with database credentials, private SSL keys, and source code. In some setups escalates to Remote Code Execution via log poisoning. Complete server confidentiality loss.",
        "solution": "Canonicalize paths before use:\n  base = os.path.abspath('/var/www/uploads')\n  target = os.path.abspath(os.path.join(base, user_input))\n  assert target.startswith(base)\nWhitelist allowed filenames. Never expose raw filesystem paths to users.",
    },
    "SSTI": {
        "what": "Server-Side Template Injection occurs when user input is passed directly to a template engine and rendered as template syntax. The attacker injects template expressions that execute on the server.",
        "impact": "In Python/Jinja2 this directly leads to Remote Code Execution via object traversal to os.system(). The attacker gains a shell on the server. Full confidentiality, integrity, and availability breach. CVSS 9.8.",
        "solution": "Never render user input as template syntax. Use sandboxed template environments. If dynamic templates are required, use a logic-less engine like Mustache. Treat template rendering with the same caution as SQL queries.",
    },
    "XXE": {
        "what": "XML External Entity injection allows an attacker to define XML entities that reference local files or remote URLs, which the parser resolves during processing and includes in the application output.",
        "impact": "Arbitrary local file read (credentials, keys, /etc/passwd). Internal SSRF to reach internal services. Denial of service via recursive entity expansion (billion laughs). In some parsers: remote code execution. Affects any endpoint accepting XML.",
        "solution": "Disable external entity processing in the XML parser. Python lxml: parser = etree.XMLParser(resolve_entities=False, no_network=True). Java SAX: set XMLConstants.FEATURE_SECURE_PROCESSING. Prefer JSON over XML for new endpoints.",
    },
    "rate limiting": {
        "what": "Authentication endpoints accept unlimited login attempts without rate limiting, lockout, or CAPTCHA. Attackers use automated tools to test thousands of credentials per minute.",
        "impact": "Successful credential stuffing using breached password databases (billions of credentials are publicly available). Brute-force of weak passwords. Account takeover at scale with minimal cost. Industry data shows credential stuffing succeeds against 0.1-2% of tested accounts.",
        "solution": "Limit failed attempts to 5 per account per 15 minutes with temporary lockout. Add IP-based rate limiting (100 req/min). Implement CAPTCHA after 3 failures. Log and alert on unusual login volumes. Consider CAPTCHA-free risk-based authentication.",
    },
    "Default credentials": {
        "what": "The application accepted widely known default credentials. Attackers test these within seconds of identifying any login interface — they are the very first check in any attack.",
        "impact": "Immediate authenticated access. If the account has admin privileges: full system compromise, access to all user data, configuration changes, and a foothold for further attacks including backdoor installation.",
        "solution": "Remove all default credentials. Force credential change on first login. Enforce minimum 12-character passwords with complexity. Implement MFA for administrative accounts. Audit and remove all unused service accounts.",
    },
    "HttpOnly": {
        "what": "Session cookies without HttpOnly are readable via JavaScript's document.cookie. Any script running on the page — including XSS payloads — can access and exfiltrate these cookies.",
        "impact": "If an XSS vulnerability exists anywhere in the application (including third-party scripts), an attacker steals the session cookie and achieves complete account takeover without the user's knowledge. This is the primary real-world exploitation path for XSS vulnerabilities.",
        "solution": "Set HttpOnly on all session cookies: Set-Cookie: session=value; HttpOnly; Secure; SameSite=Strict\nReview all cookies set by the application and ensure none containing sensitive values are accessible to JavaScript.",
    },
    "QA Compliance Score": {
        "what": "This score measures compliance with OWASP ASVS 4.0 (Application Security Verification Standard) and ISO/IEC 25010 software quality characteristics. It aggregates findings across authentication, session management, cryptography, error handling, API security, and transport security controls into a single metric.",
        "impact": "A score below 70 indicates systemic security weaknesses across multiple control areas. Such applications typically fail formal security audits and penetration tests. Regulatory requirements (GDPR Article 25, PCI-DSS, ISO 27001) mandate demonstrable security controls. Technical debt in security increases remediation cost exponentially.",
        "solution": "Address findings in order of severity. Start with CRITICAL and HIGH findings as these represent immediate exploitation risk. Each finding in this report includes specific remediation guidance. Re-run after remediation. Target 85+ for ASVS Level 1 (baseline) compliance, 90+ for applications handling sensitive data.",
    },
    "Information disclosure": {
        "what": "The server reveals version information about its software stack in HTTP response headers. This information is not needed by legitimate clients and provides valuable reconnaissance data to attackers.",
        "impact": "An attacker knowing the exact software version can look up known CVEs for that version and launch targeted exploits without exploratory scanning. This is a low-effort, high-value information gathering step in any attack.",
        "solution": "Remove or obscure version-disclosing headers. In nginx: server_tokens off; In Apache: ServerTokens Prod; ServerSignature Off; For application frameworks, consult the framework documentation to disable version headers.",
    },
    "Plaintext HTTP": {
        "what": "The application serves content over HTTP without TLS encryption. All data exchanged between the user and server — including credentials, session tokens, and personal data — is transmitted in cleartext.",
        "impact": "Any network observer (ISP, public Wi-Fi operator, router on the path, or an attacker performing ARP spoofing) can read and modify all traffic. Session hijacking requires only a passive network tap. This is a complete confidentiality and integrity failure.",
        "solution": "Obtain a TLS certificate (free via Let's Encrypt) and configure the web server to serve all content over HTTPS. Redirect all HTTP requests to HTTPS with a 301 permanent redirect. Then add HSTS to prevent future HTTP access.",
    },
}

def _enrich_description(title: str, description: str) -> str:
    for key, expl in FINDING_EXPLANATIONS.items():
        if key.lower() in title.lower():
            return (
                description + '\n\n'
                'WHAT THIS IS\n' + expl['what'] + '\n\n'
                'BUSINESS IMPACT\n' + expl['impact'] + '\n\n'
                'HOW TO FIX\n' + expl['solution']
            )
    return description

def generate_pdf(result: ScanResult, output_path: str) -> str:
    from reportlab.lib.pagesizes import A4
    from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
    from reportlab.lib.units import cm
    from reportlab.lib import colors
    from reportlab.platypus import (
        SimpleDocTemplate, Paragraph, Spacer, Table,
        TableStyle, HRFlowable,
    )

    PURPLE      = colors.HexColor("#9B59B6")
    PURPLE_DARK = colors.HexColor("#6C3483")
    BG_DARK     = colors.HexColor("#1a0a2e")

    Path(output_path).parent.mkdir(parents=True, exist_ok=True)
    doc = SimpleDocTemplate(
        output_path, pagesize=A4,
        leftMargin=2*cm, rightMargin=2*cm,
        topMargin=1.5*cm, bottomMargin=2*cm,
    )

    styles = getSampleStyleSheet()
    style_h2   = ParagraphStyle("h2",   fontSize=13, fontName="Helvetica-Bold",
                                textColor=PURPLE_DARK, spaceBefore=16, spaceAfter=6)
    style_body = ParagraphStyle("body", fontSize=10, fontName="Helvetica",
                                leading=15, textColor=colors.HexColor("#2c2c2c"))
    style_code = ParagraphStyle("code", fontSize=9,  fontName="Courier",
                                backColor=colors.HexColor("#f3eeff"),
                                textColor=colors.HexColor("#4A235A"), leading=13,
                                leftIndent=8, rightIndent=8)
    style_foot = ParagraphStyle("foot", fontSize=8,  fontName="Helvetica",
                                textColor=colors.HexColor("#aaaaaa"))

    summary = result.summary()
    story   = []

    hdr_data = [[
        Paragraph('<font size="26"><b><font color="#BDC3E6">ARGUS</font></b></font>', styles["Normal"]),
        Paragraph(
            '<font size="10" color="#9B59B6">Security Assessment Report</font><br/>'
            f'<font size="8" color="#7a7a9a">{datetime.utcnow().strftime("%Y-%m-%d %H:%M UTC")}</font>',
            styles["Normal"],
        ),
    ]]
    hdr = Table(hdr_data, colWidths=[8*cm, 8*cm])
    hdr.setStyle(TableStyle([
        ("BACKGROUND",    (0,0),(-1,-1), BG_DARK),
        ("TOPPADDING",    (0,0),(-1,-1), 18),
        ("BOTTOMPADDING", (0,0),(-1,-1), 18),
        ("LEFTPADDING",   (0,0),(0,-1),  20),
        ("RIGHTPADDING",  (-1,0),(-1,-1),20),
        ("VALIGN",        (0,0),(-1,-1), "MIDDLE"),
        ("ALIGN",         (1,0),(1,-1),  "RIGHT"),
    ]))
    story.append(hdr)
    story.append(Spacer(1, 0.5*cm))

    meta = [
        ["Target",          result.target],
        ["Total findings",  str(summary["total"])],
        ["Status",          summary["status"].upper()],
    ]
    meta_t = Table(meta, colWidths=[4*cm, 12*cm])
    meta_t.setStyle(TableStyle([
        ("FONTNAME",       (0,0),(-1,-1), "Helvetica"),
        ("FONTSIZE",       (0,0),(-1,-1), 10),
        ("FONTNAME",       (0,0),(0,-1),  "Helvetica-Bold"),
        ("TEXTCOLOR",      (0,0),(0,-1),  PURPLE_DARK),
        ("ROWBACKGROUNDS", (0,0),(-1,-1), [colors.HexColor("#faf7ff"), colors.white]),
        ("GRID",           (0,0),(-1,-1), 0.25, colors.HexColor("#d7bde2")),
        ("TOPPADDING",     (0,0),(-1,-1), 6),
        ("BOTTOMPADDING",  (0,0),(-1,-1), 6),
        ("LEFTPADDING",    (0,0),(-1,-1), 10),
    ]))
    story.append(meta_t)
    story.append(Spacer(1, 0.5*cm))

    ai_meta = result.metadata.get("ai_analysis", {})
    if ai_meta.get("executive_summary"):
        story.append(Paragraph("Executive Summary", style_h2))
        story.append(Paragraph(ai_meta["executive_summary"], style_body))
        risk = ai_meta.get("risk_score")
        if risk is not None:
            story.append(Paragraph(f"<b>Overall Risk Score:</b> {risk}/100", style_body))
        story.append(Spacer(1, 0.3*cm))

    story.append(Paragraph("Severity Overview", style_h2))
    sev_rows = [["Severity", "Count"]]
    for sev in SEVERITY_ORDER:
        c = summary["by_severity"].get(sev.value, 0)
        if c:
            sev_rows.append([sev.value.upper(), str(c)])
    sev_t = Table(sev_rows, colWidths=[6*cm, 4*cm])
    sev_t.setStyle(TableStyle([
        ("FONTNAME",       (0,0),(-1,-1),  "Helvetica"),
        ("FONTSIZE",       (0,0),(-1,-1),  10),
        ("FONTNAME",       (0,0),(-1,0),   "Helvetica-Bold"),
        ("BACKGROUND",     (0,0),(-1,0),   BG_DARK),
        ("TEXTCOLOR",      (0,0),(-1,0),   colors.HexColor("#BDC3E6")),
        ("ROWBACKGROUNDS", (0,1),(-1,-1),  [colors.HexColor("#faf7ff"), colors.white]),
        ("GRID",           (0,0),(-1,-1),  0.25, colors.HexColor("#d7bde2")),
        ("TOPPADDING",     (0,0),(-1,-1),  6),
        ("BOTTOMPADDING",  (0,0),(-1,-1),  6),
        ("LEFTPADDING",    (0,0),(-1,-1),  10),
    ]))
    story.append(sev_t)
    story.append(Spacer(1, 0.5*cm))

    story.append(Paragraph("Findings", style_h2))
    sorted_findings = sorted(result.findings, key=lambda f: SEVERITY_ORDER.index(f.severity))

    for i, finding in enumerate(sorted_findings, 1):
        hex_c = _severity_color_hex(finding.severity)
        sev_label = f'<font color="{hex_c}"><b>[{finding.severity.value.upper()}]</b></font>'
        story.append(Paragraph(f"{i}. {sev_label} {finding.title}", style_h2))
        enriched_desc = _enrich_description(finding.title, finding.description)
        story.append(Paragraph(enriched_desc.replace("\n","<br/>"), style_body))
        if finding.evidence:
            story.append(Spacer(1, 0.2*cm))
            story.append(Paragraph(finding.evidence.replace("\n","<br/>"), style_code))
        if finding.cve:
            story.append(Paragraph(f"<b>CVE:</b> {finding.cve}", style_body))
        if finding.remediation:
            story.append(Paragraph(f"<b>Remediation:</b> {finding.remediation}", style_body))
        story.append(Spacer(1, 0.3*cm))
        story.append(HRFlowable(width="100%", thickness=0.5,
                                color=colors.HexColor("#d7bde2")))
        story.append(Spacer(1, 0.2*cm))

    story.append(Spacer(1, 1*cm))
    story.append(HRFlowable(width="100%", thickness=0.5,
                            color=colors.HexColor("#9B59B6")))
    story.append(Spacer(1, 0.2*cm))
    story.append(Paragraph(COPYRIGHT, style_foot))

    doc.build(story)
    return output_path

def generate_docx(result: ScanResult, output_path: str) -> str:
    from docx import Document
    from docx.shared import Pt, RGBColor
    from docx.enum.text import WD_ALIGN_PARAGRAPH

    Path(output_path).parent.mkdir(parents=True, exist_ok=True)
    doc = Document()

    title = doc.add_heading("ARGUS — Security Assessment Report", 0)
    title.runs[0].font.color.rgb = RGBColor(0x6C, 0x34, 0x83)
    title.alignment = WD_ALIGN_PARAGRAPH.LEFT

    p = doc.add_paragraph()
    p.add_run("Target: ").bold = True
    p.add_run(result.target)

    p2 = doc.add_paragraph()
    p2.add_run("Date: ").bold = True
    p2.add_run(datetime.utcnow().strftime("%Y-%m-%d %H:%M UTC"))

    doc.add_paragraph()

    ai_meta = result.metadata.get("ai_analysis", {})
    if ai_meta.get("executive_summary"):
        h = doc.add_heading("Executive Summary", level=1)
        h.runs[0].font.color.rgb = RGBColor(0x6C, 0x34, 0x83)
        doc.add_paragraph(ai_meta["executive_summary"])
        if ai_meta.get("risk_score") is not None:
            p = doc.add_paragraph()
            p.add_run("Overall Risk Score: ").bold = True
            p.add_run(f"{ai_meta['risk_score']}/100")
        doc.add_paragraph()

    h = doc.add_heading("Severity Overview", level=1)
    h.runs[0].font.color.rgb = RGBColor(0x6C, 0x34, 0x83)
    summary = result.summary()
    table = doc.add_table(rows=1, cols=2)
    table.style = "Light Grid Accent 4"
    hdr = table.rows[0].cells
    hdr[0].text, hdr[1].text = "Severity", "Count"
    for sev in SEVERITY_ORDER:
        c = summary["by_severity"].get(sev.value, 0)
        if c:
            row = table.add_row().cells
            row[0].text = sev.value.upper()
            row[1].text = str(c)
    doc.add_paragraph()

    h = doc.add_heading("Findings", level=1)
    h.runs[0].font.color.rgb = RGBColor(0x6C, 0x34, 0x83)
    sorted_findings = sorted(result.findings, key=lambda f: SEVERITY_ORDER.index(f.severity))
    for i, finding in enumerate(sorted_findings, 1):
        h2 = doc.add_heading(f"{i}. [{finding.severity.value.upper()}] {finding.title}", level=2)
        h2.runs[0].font.color.rgb = RGBColor(0x6C, 0x34, 0x83)
        enriched_desc = _enrich_description(finding.title, finding.description)
        doc.add_paragraph(enriched_desc)
        if finding.evidence:
            p = doc.add_paragraph()
            p.add_run("Evidence: ").bold = True
            p.add_run(finding.evidence)
        if finding.cve:
            p = doc.add_paragraph()
            p.add_run("CVE: ").bold = True
            p.add_run(finding.cve)
        if finding.remediation:
            p = doc.add_paragraph()
            p.add_run("Remediation: ").bold = True
            p.add_run(finding.remediation)

    doc.add_paragraph()
    doc.add_paragraph(COPYRIGHT).runs[0].font.color.rgb = RGBColor(0xAA, 0xAA, 0xAA)
    doc.save(output_path)
    return output_path

def generate(result: ScanResult, fmt: str = "pdf", output_dir: str = "./argus_output") -> str:
    ts = datetime.utcnow().strftime("%Y%m%d_%H%M%S")
    safe = result.target.replace("https://","").replace("http://","").replace("/","_")
    filename = f"argus_{safe}_{ts}.{fmt}"
    output_path = os.path.join(output_dir, filename)
    if fmt == "pdf":
        return generate_pdf(result, output_path)
    elif fmt == "docx":
        return generate_docx(result, output_path)
    else:
        raise ValueError(f"Unsupported format: {fmt}")

def generate_full_report(run_results: dict, output_dir: str = "./argus_output") -> str:
    from reportlab.lib.pagesizes import A4
    from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
    from reportlab.lib.units import cm
    from reportlab.lib import colors
    from reportlab.platypus import (
        SimpleDocTemplate, Paragraph, Spacer, Table,
        TableStyle, HRFlowable, PageBreak,
    )

    PURPLE      = colors.HexColor("#9B59B6")
    PURPLE_DARK = colors.HexColor("#6C3483")
    BG_DARK     = colors.HexColor("#1a0a2e")
    GREEN       = colors.HexColor("#27ae60")
    RED         = colors.HexColor("#e74c3c")
    ORANGE      = colors.HexColor("#e67e22")
    YELLOW      = colors.HexColor("#f1c40f")

    from datetime import datetime
    import os
    ts = datetime.utcnow().strftime("%Y%m%d_%H%M%S")
    os.makedirs(output_dir, exist_ok=True)
    output_path = os.path.join(output_dir, f"argus_full_report_{ts}.pdf")

    doc = SimpleDocTemplate(output_path, pagesize=A4,
                            leftMargin=2*cm, rightMargin=2*cm,
                            topMargin=1.5*cm, bottomMargin=2*cm)

    styles = getSampleStyleSheet()
    h1  = ParagraphStyle("h1",  fontSize=22, fontName="Helvetica-Bold", textColor=PURPLE_DARK, spaceAfter=8)
    h2  = ParagraphStyle("h2",  fontSize=14, fontName="Helvetica-Bold", textColor=PURPLE_DARK, spaceBefore=14, spaceAfter=6)
    h3  = ParagraphStyle("h3",  fontSize=12, fontName="Helvetica-Bold", textColor=colors.HexColor("#2c2c2c"), spaceBefore=10, spaceAfter=4)
    body = ParagraphStyle("body", fontSize=10, fontName="Helvetica", leading=15, textColor=colors.HexColor("#2c2c2c"))
    code = ParagraphStyle("code", fontSize=9, fontName="Courier",
                          backColor=colors.HexColor("#f3eeff"), leading=13,
                          leftIndent=8, rightIndent=8)
    foot = ParagraphStyle("foot", fontSize=8, fontName="Helvetica", textColor=colors.HexColor("#aaaaaa"))
    tier_label = ParagraphStyle("tier", fontSize=10, fontName="Helvetica-Bold",
                                textColor=colors.white, spaceBefore=0, spaceAfter=0)

    func  = run_results.get("functional", {})
    sec   = run_results.get("security", {})
    comp  = run_results.get("compliance", {})
    deps  = run_results.get("dependencies", {})
    story = []

    def hr():
        return HRFlowable(width="100%", thickness=0.5, color=colors.HexColor("#d7bde2"))

    def tier_header(label: str, color: colors.HexColor, audience: str):
        data = [[Paragraph(f"<b>{label}</b>", tier_label),
                 Paragraph(f"<font size=9>Audience: {audience}</font>", tier_label)]]
        t = Table(data, colWidths=[10*cm, 6*cm])
        t.setStyle(TableStyle([
            ("BACKGROUND",    (0,0),(-1,-1), color),
            ("TOPPADDING",    (0,0),(-1,-1), 10),
            ("BOTTOMPADDING", (0,0),(-1,-1), 10),
            ("LEFTPADDING",   (0,0),(0,-1),  16),
            ("RIGHTPADDING",  (-1,0),(-1,-1),16),
            ("VALIGN",        (0,0),(-1,-1), "MIDDLE"),
            ("ALIGN",         (1,0),(1,-1),  "RIGHT"),
        ]))
        return t

    hdr_data = [[
        Paragraph('<font size="26"><b><font color="#BDC3E6">ARGUS</font></b></font>', styles["Normal"]),
        Paragraph('<font size="10" color="#9B59B6">Full Quality & Security Report</font><br/>'
                  f'<font size="8" color="#7a7a9a">{datetime.utcnow().strftime("%Y-%m-%d %H:%M UTC")}</font>',
                  styles["Normal"]),
    ]]
    hdr = Table(hdr_data, colWidths=[8*cm, 8*cm])
    hdr.setStyle(TableStyle([
        ("BACKGROUND", (0,0),(-1,-1), BG_DARK),
        ("TOPPADDING", (0,0),(-1,-1), 18), ("BOTTOMPADDING", (0,0),(-1,-1), 18),
        ("LEFTPADDING", (0,0),(0,-1), 20), ("RIGHTPADDING", (-1,0),(-1,-1), 20),
        ("VALIGN", (0,0),(-1,-1), "MIDDLE"), ("ALIGN", (1,0),(1,-1), "RIGHT"),
    ]))
    story.append(hdr)
    story.append(Spacer(1, 0.8*cm))

    story.append(tier_header("TIER 1 — EXECUTIVE SUMMARY", PURPLE_DARK, "Management / Stakeholders"))
    story.append(Spacer(1, 0.4*cm))

    total_tests  = func.get("total", 0)
    passed_tests = func.get("passed", 0)
    pass_pct     = func.get("pass_pct", 0)
    crit_sec     = sec.get("critical", 0)
    high_sec     = sec.get("high", 0)
    comp_score   = comp.get("score", 0)
    dep_vulns    = deps.get("total_vulns", 0)

    exec_rows = [
        ["Metric",                   "Result",          "Status"],
        ["Functional Tests",         f"{passed_tests}/{total_tests} passed", "✓ PASS" if pass_pct >= 80 else "✗ FAIL"],
        ["Pass Rate",                f"{pass_pct}%",    "✓ PASS" if pass_pct >= 80 else "✗ FAIL"],
        ["Security Findings",        str(sec.get("total_findings",0)), "REVIEW" if crit_sec + high_sec > 0 else "✓ OK"],
        ["Critical Vulnerabilities", str(crit_sec),     "✗ URGENT" if crit_sec > 0 else "✓ OK"],
        ["Compliance Score",         f"{comp_score}/100", "✓ PASS" if comp_score >= 70 else "✗ FAIL"],
        ["Dependency Vulnerabilities", str(dep_vulns),  "✗ URGENT" if dep_vulns > 0 else "✓ OK"],
    ]
    et = Table(exec_rows, colWidths=[7*cm, 5*cm, 4*cm])
    et.setStyle(TableStyle([
        ("FONTNAME",       (0,0),(-1,-1), "Helvetica"),
        ("FONTSIZE",       (0,0),(-1,-1), 10),
        ("FONTNAME",       (0,0),(-1,0),  "Helvetica-Bold"),
        ("BACKGROUND",     (0,0),(-1,0),  BG_DARK),
        ("TEXTCOLOR",      (0,0),(-1,0),  colors.HexColor("#BDC3E6")),
        ("ROWBACKGROUNDS", (0,1),(-1,-1), [colors.HexColor("#faf7ff"), colors.white]),
        ("GRID",           (0,0),(-1,-1), 0.25, colors.HexColor("#d7bde2")),
        ("TOPPADDING",     (0,0),(-1,-1), 7), ("BOTTOMPADDING", (0,0),(-1,-1), 7),
        ("LEFTPADDING",    (0,0),(-1,-1), 10),
    ]))
    story.append(et)

    if pass_pct >= 80 and crit_sec == 0 and comp_score >= 70:
        verdict = "✓ READY FOR RELEASE — All quality gates passed."
        verdict_color = GREEN
    elif crit_sec > 0:
        verdict = f"✗ BLOCKED — {crit_sec} critical security vulnerabilities must be resolved before release."
        verdict_color = RED
    else:
        verdict = f"⚠ CONDITIONAL — {100-pass_pct}% test failures and {high_sec} high-severity issues require attention."
        verdict_color = ORANGE

    story.append(Spacer(1, 0.4*cm))
    vdata = [[Paragraph(f"<b>VERDICT: {verdict}</b>",
                        ParagraphStyle("v", fontSize=11, fontName="Helvetica-Bold",
                                       textColor=colors.white))]]
    vt = Table(vdata, colWidths=[16*cm])
    vt.setStyle(TableStyle([
        ("BACKGROUND",    (0,0),(-1,-1), verdict_color),
        ("TOPPADDING",    (0,0),(-1,-1), 12), ("BOTTOMPADDING", (0,0),(-1,-1), 12),
        ("LEFTPADDING",   (0,0),(-1,-1), 16),
    ]))
    story.append(vt)
    story.append(PageBreak())

    story.append(tier_header("TIER 2 — TECHNICAL BREAKDOWN", colors.HexColor("#2980b9"), "QA Engineers"))
    story.append(Spacer(1, 0.4*cm))

    story.append(Paragraph("Functional Test Results", h2))
    for case in func.get("cases", []):
        status_color = "#27ae60" if case["passed"] else "#e74c3c"
        status_icon  = "✓" if case["passed"] else "✗"
        story.append(Paragraph(
            f'<font color="{status_color}"><b>{status_icon}</b></font> {case["name"]} '
            f'<font size="9" color="#888">[{case.get("duration",0):.2f}s]</font>', h3
        ))
        for step in case.get("steps", []):
            step_icon = "✓" if step["passed"] else "✗"
            step_color = "#27ae60" if step["passed"] else "#e74c3c"
            story.append(Paragraph(
                f'  <font color="{step_color}">{step_icon}</font> {step["name"]}: {step.get("evidence","")}',
                body
            ))
            if step.get("error"):
                story.append(Paragraph(f'    ERROR: {step["error"]}', code))

        if case.get("screenshot"):
            story.append(Paragraph(f'Screenshot: {case["screenshot"]}', code))
        story.append(hr())

    if dep_vulns > 0:
        story.append(Paragraph("Dependency Vulnerabilities", h2))
        dep_rows = [["Package", "Version", "Vuln ID", "Severity", "Ecosystem"]]
        for v in deps.get("vulns", []):
            dep_rows.append([
                v.get("package","?"), v.get("version","?"),
                v.get("vuln_id","?"), v.get("severity","?"),
                v.get("ecosystem","?"),
            ])
        dt = Table(dep_rows, colWidths=[4*cm, 3*cm, 4*cm, 3*cm, 2*cm])
        dt.setStyle(TableStyle([
            ("FONTNAME",    (0,0),(-1,-1), "Helvetica"),
            ("FONTSIZE",    (0,0),(-1,-1), 9),
            ("BACKGROUND",  (0,0),(-1,0),  BG_DARK),
            ("TEXTCOLOR",   (0,0),(-1,0),  colors.HexColor("#BDC3E6")),
            ("GRID",        (0,0),(-1,-1), 0.25, colors.HexColor("#d7bde2")),
            ("TOPPADDING",  (0,0),(-1,-1), 5), ("BOTTOMPADDING", (0,0),(-1,-1), 5),
            ("LEFTPADDING", (0,0),(-1,-1), 8),
        ]))
        story.append(dt)
    story.append(PageBreak())

    story.append(tier_header("TIER 3 — SECURITY INSIGHTS", RED, "Developers / Security Team"))
    story.append(Spacer(1, 0.4*cm))

    if comp:
        story.append(Paragraph("OWASP ASVS 4.0 + ISO 25010 Compliance", h2))
        story.append(Paragraph(
            f"Score: <b>{comp.get('score',0)}/100</b> — {comp.get('level','N/A')}  |  "
            f"Critical: {comp.get('critical',0)}  High: {comp.get('high',0)}  Medium: {comp.get('medium',0)}",
            body
        ))
        story.append(Spacer(1, 0.3*cm))

    story.append(Paragraph("DAST Findings", h2))
    from argus.core.models import Severity
    SEV_ORDER = [Severity.CRITICAL, Severity.HIGH, Severity.MEDIUM, Severity.LOW, Severity.INFO]
    findings = sorted(
        sec.get("findings", []),
        key=lambda f: SEV_ORDER.index(Severity(f["severity"])) if f.get("severity") in [s.value for s in SEV_ORDER] else 99
    )
    for i, f in enumerate(findings, 1):
        sev   = f.get("severity","info").upper()
        sev_c = {"CRITICAL":"#c0392b","HIGH":"#e67e22","MEDIUM":"#d4ac0d","LOW":"#2980b9","INFO":"#7f8c8d"}.get(sev,"#7f8c8d")
        story.append(Paragraph(
            f'{i}. <font color="{sev_c}"><b>[{sev}]</b></font> {f.get("title","")}', h3
        ))
        story.append(Paragraph(f.get("description","").replace("\n","<br/>"), body))
        if f.get("evidence"):
            story.append(Paragraph(f.get("evidence","").replace("\n","<br/>"), code))
        if f.get("remediation"):
            story.append(Paragraph(f'<b>Remediation:</b> {f["remediation"]}', body))
        story.append(hr())

    story.append(Spacer(1, 0.5*cm))
    story.append(hr())
    story.append(Paragraph(COPYRIGHT, foot))

    doc.build(story)
    return output_path
