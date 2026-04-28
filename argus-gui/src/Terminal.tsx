

import { useState, useRef, useEffect, useCallback } from "react";
import { invoke } from "@tauri-apps/api/core";
import { listen } from "@tauri-apps/api/event";

interface Line { text: string; cls: string; ts: string; }
interface Session { id: number; title: string; lines: Line[]; running: boolean; }
interface ScanOutput { line: string; done: boolean; error?: string; }

const ALIASES: Record<string, string> = {
  "scan":    "argus scan --target",
  "web":     "argus scan --target $1 --modules web",
  "recon":   "argus recon --target",
  "ai":      "argus ai-test --endpoint",
  "report":  "argus report -i",
  "help":    "__help__",
  "version": "argus --version",
  "clear":   "__clear__",
  "?":       "__help__",
};

const PRESETS = [
  { label: "argus scan",   cmd: "argus scan --target ",    desc: "Full scan" },
  { label: "argus web",    cmd: "argus scan --target  --modules web", desc: "Web pentest" },
  { label: "argus recon",  cmd: "argus recon --target ",   desc: "Subdomain recon" },
  { label: "nmap -sV",     cmd: "nmap -sV -p 80,443,22,8080 ", desc: "Port scan" },
  { label: "nmap full",    cmd: "nmap -sV -sC -p- ",       desc: "Full port scan" },
  { label: "nuclei",       cmd: "nuclei -u ",              desc: "Nuclei templates" },
  { label: "ffuf",         cmd: "ffuf -u https://FUZZ.target.com -w wordlist.txt", desc: "Subdomain fuzz" },
  { label: "curl headers", cmd: "curl -I ",                desc: "HTTP headers" },
  { label: "whois",        cmd: "whois ",                  desc: "Domain info" },
  { label: "dig",          cmd: "dig ANY ",                desc: "DNS lookup" },
];

const COMPLETIONS = [
  "argus scan --target ", "argus web --target ", "argus recon --target ",
  "argus ai-test --endpoint ", "argus report -i ", "argus analyze -i ",
  "argus --help", "argus --version",
  "nmap -sV ", "nmap -sC -sV ", "nmap -p- ",
  "nuclei -u ", "ffuf -u ", "curl -I ", "whois ", "dig ",
];

function ts(): string {
  return new Date().toLocaleTimeString("en-US", { hour12: false });
}

function lineClass(l: string): string {
  if (l.includes("CRITICAL"))  return "crit";
  if (l.includes("HIGH"))      return "high";
  if (l.includes("MEDIUM"))    return "med";
  if (l.includes("LOW") && !l.includes("ALLOW")) return "low";
  if (l.startsWith("✓") || l.includes("[OK]"))   return "ok";
  if (l.startsWith("✗") || l.toLowerCase().includes("error")) return "err";
  if (l.startsWith("·") || l.startsWith("[*]"))  return "sys";
  return "";
}

const HELP_TEXT = `
ARGUS — Open Source Security Platform v1.2.0
Copyright (c) 2026 Octarinox · MIT License
github.com/Octarinox/Octar-Lab

COMMANDS:
  argus scan --target <url>          Full scan (recon+web+network)
  argus web  --target <url>          Web pentest only
  argus recon --target <domain>      Subdomain + DNS recon
  argus ai-test --endpoint <url>     AI prompt injection testing
  argus report -i <file.json>        Generate PDF/DOCX report
  argus analyze -i <file.json> \
    --provider groq --api-key <key>  AI re-analyze findings

FLAGS:
  --format pdf|docx|json             Output format (default: pdf)
  --output ./dir                     Output directory
  --modules recon,web,network,ai     Select modules
  --ai-provider anthropic|openai|groq
  --ai-key <key>                     API key
  --verbose                          Verbose output

ALIASES (Terminal shortcuts):
  scan <url>     → argus scan --target <url>
  web  <url>     → argus scan --target <url> --modules web
  recon <domain> → argus recon --target <domain>
  ai <url>       → argus ai-test --endpoint <url>
  clear / Ctrl+L → clear terminal
  help / ?       → show this help

EXTERNAL TOOLS (via Terminal):
  nmap -sV <host>            Port scan with version detection
  nmap -sC -sV -p- <host>   Full aggressive scan
  nuclei -u <url>            Template-based vuln scan
  ffuf -u https:
  curl -I <url>              HTTP headers
  dig ANY <domain>           DNS records
  whois <domain>             Domain registration info
`.trim();

function resolveAlias(cmd: string): string {
  const parts = cmd.trim().split(/\s+/);
  const alias = ALIASES[parts[0]];
  if (!alias) return cmd;
  if (alias === "__clear__") return "__clear__";
  if (alias === "__help__")  return "__help__";
  return alias + " " + parts.slice(1).join(" ");
}

export default function TerminalPanel() {
  const [sessions, setSessions]   = useState<Session[]>([{ id: 1, title: "session 1", lines: [], running: false }]);
  const [activeId, setActiveId]   = useState(1);
  const [input, setInput]         = useState("");
  const [history, setHistory]     = useState<string[]>([]);
  const [histIdx, setHistIdx]     = useState(-1);
  const [suggestion, setSuggestion] = useState("");
  const inputRef  = useRef<HTMLInputElement>(null);
  const outputRef = useRef<HTMLDivElement>(null);
  const nextId    = useRef(2);
  const unlistenRef = useRef<(() => void) | null>(null);

  const active = sessions.find(s => s.id === activeId)!;

  useEffect(() => {
    outputRef.current?.scrollTo(0, outputRef.current.scrollHeight);
  }, [sessions, activeId]);

  function updateSession(id: number, fn: (s: Session) => Session) {
    setSessions(ss => ss.map(s => s.id === id ? fn(s) : s));
  }

  function addLine(id: number, text: string, cls?: string) {
    updateSession(id, s => ({
      ...s,
      lines: [...s.lines, { text, cls: cls ?? lineClass(text), ts: ts() }]
    }));
  }

  function newSession() {
    const id = nextId.current++;
    setSessions(ss => [...ss, { id, title: `session ${id}`, lines: [], running: false }]);
    setActiveId(id);
  }

  function closeSession(id: number) {
    if (sessions.length === 1) return;
    setSessions(ss => ss.filter(s => s.id !== id));
    if (activeId === id) setActiveId(sessions.find(s => s.id !== id)!.id);
  }

  function clearSession() {
    updateSession(activeId, s => ({ ...s, lines: [] }));
  }

  function exportHistory() {
    const text = active.lines.map(l => `[${l.ts}] ${l.text}`).join("\n");
    const blob = new Blob([text], { type: "text/plain" });
    const url  = URL.createObjectURL(blob);
    const a = document.createElement("a"); a.href = url;
    a.download = `argus-terminal-${Date.now()}.txt`; a.click();
    URL.revokeObjectURL(url);
  }

  const runCmd = useCallback(async (rawCmd: string) => {
    const cmd = rawCmd.trim();
    if (!cmd) return;

    const resolved = resolveAlias(cmd);
    if (resolved === "__clear__") { clearSession(); return; }

    setHistory(h => [cmd, ...h.filter(x => x !== cmd)].slice(0, 100));
    setHistIdx(-1);
    setInput("");
    setSuggestion("");

    addLine(activeId, `› ${cmd}`, "sys");

    if (resolved === "__help__") {
      HELP_TEXT.split("\n").forEach(line => {
        const cls = line.startsWith("  argus") || line.startsWith("  nmap") ? "sys"
                  : line.startsWith("COMMANDS") || line.startsWith("FLAGS") || line.startsWith("ALIASES") || line.startsWith("EXTERNAL") ? "ok"
                  : line.startsWith("ARGUS") || line.startsWith("Copyright") || line.startsWith("github") ? "med"
                  : "";
        addLine(activeId, line, cls);
      });
      setInput("");
      return;
    }

    updateSession(activeId, s => ({ ...s, running: true }));

    if (unlistenRef.current) { unlistenRef.current(); unlistenRef.current = null; }

    const ul = await listen<ScanOutput>("term-output", (e) => {
      const { line, done, error } = e.payload;
      if (error) {
        addLine(activeId, `⚠ ${line}`, "err");
      } else {
        addLine(activeId, line);
      }
      if (done) {
        updateSession(activeId, s => ({ ...s, running: false }));
        ul();
      }
    });
    unlistenRef.current = ul;

    invoke("run_terminal_cmd", { cmd: resolved }).catch((e: unknown) => {
      addLine(activeId, `Error: ${e}`, "err");
      updateSession(activeId, s => ({ ...s, running: false }));
      ul();
    });
  }, [activeId, sessions]);

  function onKeyDown(e: React.KeyboardEvent<HTMLInputElement>) {
    if (e.key === "Enter") {
      runCmd(input);
      return;
    }
    if (e.key === "Tab") {
      e.preventDefault();
      if (suggestion) { setInput(suggestion); setSuggestion(""); }
      return;
    }
    if (e.key === "ArrowUp") {
      e.preventDefault();
      const idx = Math.min(histIdx + 1, history.length - 1);
      setHistIdx(idx); setInput(history[idx] ?? "");
      return;
    }
    if (e.key === "ArrowDown") {
      e.preventDefault();
      const idx = Math.max(histIdx - 1, -1);
      setHistIdx(idx); setInput(idx === -1 ? "" : history[idx] ?? "");
      return;
    }
    if (e.key === "l" && e.ctrlKey) { e.preventDefault(); clearSession(); }
    if (e.key === "c" && e.ctrlKey && active.running) {
      e.preventDefault();
      addLine(activeId, "^C", "err");
      updateSession(activeId, s => ({ ...s, running: false }));
    }
  }

  function onInputChange(val: string) {
    setInput(val);
    setHistIdx(-1);
    if (val.length > 1) {
      const match = COMPLETIONS.find(c => c.startsWith(val) && c !== val);
      setSuggestion(match ?? "");
    } else {
      setSuggestion("");
    }
  }

  return (
    <div className="panel">
      <div className="panel-header">
        <h1>Terminal</h1>
        <p>Run argus commands, nmap, dirb, nuclei or any tool · Tab to autocomplete · ↑↓ history</p>
      </div>
      <div className="panel-body term-panel">

        {}
        <div className="presets-bar">
          {PRESETS.map(p => (
            <button key={p.label} className="preset-btn" title={p.desc}
              onClick={() => { setInput(p.cmd); inputRef.current?.focus(); }}>
              {p.label}
            </button>
          ))}
        </div>

        {}
        <div className="term-tabs">
          {sessions.map(s => (
            <div key={s.id} className={`term-tab ${s.id === activeId ? "term-tab-active" : ""}`}
              onClick={() => setActiveId(s.id)}>
              <span className={`dot ${s.running ? "dot-check" : "dot-ok"}`} style={{width:6,height:6}}/>
              {s.title}
              {sessions.length > 1 && (
                <span className="term-tab-close" onClick={e => { e.stopPropagation(); closeSession(s.id); }}>×</span>
              )}
            </div>
          ))}
          <button className="term-tab-new" onClick={newSession} title="New session">+</button>
          <div style={{marginLeft:"auto",display:"flex",gap:6}}>
            <button className="term-action-btn" onClick={clearSession} title="Clear (Ctrl+L)">Clear</button>
            <button className="term-action-btn" onClick={exportHistory} title="Export history">Export</button>
          </div>
        </div>

        <div className="term-output" ref={outputRef}>
          {active.lines.length === 0 && (
            <div className="tl sys">Terminal ready — type a command above</div>
          )}
          {active.lines.map((l, i) => (
            <div key={i} className={`tl ${l.cls}`}>
              <span className="term-ts">{l.ts}</span>
              {l.text}
            </div>
          ))}
          {active.running && <div className="tl blink">█</div>}
        </div>

        <div className="term-input-wrap">
          <div className="term-input-bar">
            <span className="term-prompt">
              {active.running ? <span style={{color:"var(--warn)"}}>⟳</span> : "›"}
            </span>
            <div className="term-input-container">
              <input
                ref={inputRef}
                className="term-input"
                value={input}
                onChange={e => onInputChange(e.target.value)}
                onKeyDown={onKeyDown}
                placeholder={active.running ? "running... (Ctrl+C to stop)" : "command..."}
                disabled={active.running}
                autoComplete="off"
                spellCheck={false}
              />
              {suggestion && (
                <span className="term-suggestion">
                  {suggestion.slice(input.length)}
                  <span className="term-suggestion-hint"> [Tab]</span>
                </span>
              )}
            </div>
            <button className="term-run-btn"
              onClick={() => active.running ? null : runCmd(input)}
              disabled={active.running || !input.trim()}>
              Run
            </button>
          </div>
          <div className="term-hints">
            <span>↑↓ history</span>
            <span>Tab autocomplete</span>
            <span>Ctrl+L clear</span>
            <span>Ctrl+C stop</span>
          </div>
        </div>

      </div>
    </div>
  );
}
