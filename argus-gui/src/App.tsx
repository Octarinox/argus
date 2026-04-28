

import { useState, useEffect, useRef, useCallback } from "react";
import { invoke } from "@tauri-apps/api/core";
import { listen } from "@tauri-apps/api/event";
import "./App.css";
import TerminalPanel from "./Terminal";
import DocsPanel from "./Docs";
import TestManager from "./TestManager";
import Dashboard from "./Dashboard";
import PluginsPanel from "./Plugins";

type Tab = "scan" | "web" | "aitest" | "qa" | "tests" | "terminal" | "dashboard" | "plugins" | "docs" | "about" | "settings";
type Status = "idle" | "running" | "done" | "error";

interface Line { text: string; cls: string; error?: string; }
interface ScanOutput { line: string; done: boolean; error?: string; }
interface Settings {
  aiProvider: string; aiKey: string; aiModel: string;
  outputDir: string; defaultFormat: string;
}

const DEF: Settings = { aiProvider:"", aiKey:"", aiModel:"", outputDir:"./argus_output", defaultFormat:"pdf" };

function lineClass(l: string): string {
  if (l.includes("CRITICAL"))         return "crit";
  if (l.includes("HIGH"))             return "high";
  if (l.includes("MEDIUM"))           return "med";
  if (l.includes("LOW") && !l.includes("ALLOW")) return "low";
  if (l.startsWith("✓") || l.includes("[OK]"))   return "ok";
  if (l.startsWith("✗") || l.includes("Error") || l.includes("error")) return "err";
  if (l.startsWith("·") || l.startsWith(" ·"))   return "sys";
  return "";
}

function Terminal({ lines, status }: { lines: Line[]; status: Status }) {
  const ref = useRef<HTMLDivElement>(null);
  useEffect(() => { ref.current?.scrollTo(0, ref.current.scrollHeight); }, [lines]);
  return (
    <div className="terminal-wrap fade-in">
      <div className="terminal-titlebar">
        <div className="terminal-dots">
          <span className="tdot tdot-r"/><span className="tdot tdot-y"/><span className="tdot tdot-g"/>
        </div>
        <span className="terminal-title">ARGUS OUTPUT</span>
        <span style={{fontSize:11,color:"var(--muted)"}}>
          {status === "running" ? "● LIVE" : status === "done" ? "✓ DONE" : status === "error" ? "✗ ERROR" : ""}
        </span>
      </div>
      <div className="terminal" ref={ref}>
        {lines.map((l,i) =>
          l.error ? (
            <details key={i} className="err-detail">
              <summary className="err-summary">⚠ {l.text.slice(0,80)}</summary>
              <div className="err-body">{l.error}</div>
            </details>
          ) : (
            <div key={i} className={`tl ${l.cls}`}>{l.text}</div>
          )
        )}
        {status === "running" && <div className="tl blink">█</div>}
      </div>
    </div>
  );
}

export default function App() {
  const [tab, setTab]           = useState<Tab>("scan");
  const [argusOk, setArgusOk]   = useState<boolean|null>(null);
  const [scanning, setScanning] = useState(false);
  const [settings, setSettings] = useState<Settings>(DEF);

  const [target, setTarget]   = useState("");
  const [mods, setMods]       = useState({recon:true,web:true,network:true,ai:false});
  const [scanStatus, setSS]   = useState<Status>("idle");
  const [scanLines, setSL]    = useState<Line[]>([]);

  const [endpoint, setEP]     = useState("");
  const [aiStatus, setAS]     = useState<Status>("idle");
  const [aiLines, setAL]      = useState<Line[]>([]);

  useEffect(() => {
    invoke<boolean>("check_argus").then(setArgusOk).catch(()=>setArgusOk(false));
    try { const s = localStorage.getItem("argus_s"); if(s) setSettings(JSON.parse(s)); } catch{}
  },[]);

  function saveSetting(s: Settings) { setSettings(s); localStorage.setItem("argus_s", JSON.stringify(s)); }

  const listenScan = useCallback(async (
    invokeCmd: string, args: Record<string,unknown>,
    setStatus: (s:Status)=>void, setLines: React.Dispatch<React.SetStateAction<Line[]>>
  ) => {
    setStatus("running"); setLines([]); setScanning(true);
    const ul = await listen<ScanOutput>("scan-output", (e) => {
      const {line, done, error} = e.payload;
      setLines(p => [...p, { text: line, cls: lineClass(line), error }]);
      if (done) {
        setStatus(line.startsWith("✓") ? "done" : "error");
        setScanning(false); ul();
      }
    });
    invoke(invokeCmd, args).catch((e: unknown) => {
      setLines(p => [...p, { text: `Error: ${e}`, cls: "err" }]);
      setStatus("error"); setScanning(false); ul();
    });
  }, []);

  async function startScan() {
    const modList = (Object.keys(mods) as (keyof typeof mods)[]).filter(k=>mods[k]).join(",");
    await listenScan("run_scan", {
      target: target.trim(), modules: modList,
      format: settings.defaultFormat, outputDir: settings.outputDir,
      aiProvider: settings.aiProvider||null, aiKey: settings.aiKey||null,
    }, setSS, setSL);
  }

  async function startWeb() {
    await listenScan("run_web", {
      target: target.trim(), format: settings.defaultFormat, outputDir: settings.outputDir,
    }, setSS, setSL);
  }

  async function startAiTest() {
    await listenScan("run_ai_test", {
      endpoint: endpoint.trim(), format: settings.defaultFormat, outputDir: settings.outputDir,
    }, setAS, setAL);
  }

  const navItems: [Tab, string, string, string?][] = [
    ["scan",      "⬡", "Full Scan",      undefined],
    ["web",       "◈", "Web Pentest",    undefined],
    ["aitest",    "◎", "AI Red Team",    undefined],
    ["qa",        "✓", "QA Compliance",  undefined],
    ["tests",     "⊞", "Test Manager",   undefined],
    ["terminal",  "⌨", "Terminal",       undefined],
    ["dashboard", "◑", "Dashboard",      undefined],
    ["plugins",   "⊕", "Plugins",        undefined],
    ["docs",      "📄", "Documentation", undefined],
    ["about",     "◉", "About",          undefined],
    ["settings",  "⚙", "Settings",       undefined],
  ];

  return (
    <div className={`app ${scanning ? "scanning" : ""}`}>
      <aside className="sidebar">
        <div className="logo-wrap">
          <div className="logo-eye">◉</div>
          <div><div className="logo-name">ARGUS</div><div className="logo-tag">Security Platform</div></div>
        </div>

        <div className="nav-section">
          <div className="nav-label">Tools</div>
          {navItems.slice(0,8).map(([id,icon,label,badge])=>(
            <button key={id} className={`nav-btn ${tab===id?"active":""}`} onClick={()=>setTab(id)}>
              <span className="nav-icon">{icon}</span>{label}
              {badge && <span className="nav-badge">{badge}</span>}
            </button>
          ))}
        </div>

        <div className="nav-section">
          <div className="nav-label">Info</div>
          {navItems.slice(8).map(([id,icon,label])=>(
            <button key={id} className={`nav-btn ${tab===id?"active":""}`} onClick={()=>setTab(id)}>
              <span className="nav-icon">{icon}</span>{label}
            </button>
          ))}
        </div>

        <div className="nav-section-footer">
          <div className="nav-coming-label">Soon</div>
          {([
            ["⌁","Visual Recorder"],
            ["⊛","Self-Healing AI"],
            ["⊜","Scheduled Scans"],
          ] as const).map(([icon,label])=>(
            <div key={label} className="nav-btn-cs">
              <span className="nav-icon" style={{opacity:0.5}}>{icon}</span>
              {label}
              <span className="nav-cs-badge">Soon</span>
            </div>
          ))}
        </div>

        <div className="sb-footer">
          <span className={`dot ${argusOk===null?"dot-check":argusOk?"dot-ok":"dot-err"}`}/>
          <span>{argusOk===null?"checking...":argusOk?"argus ready":"argus not found"}</span>
        </div>
      </aside>

      <main className="main">

        {}
        {tab==="scan" && (
          <div className="panel">
            <div className="panel-header">
              <h1>Full Scan</h1>
              <p>Recon · Web · Network · optional AI analysis</p>
            </div>
            <div className="panel-body">
              {scanStatus==="running" && <div className="scan-progress"><div className="scan-progress-bar"/></div>}
              <div className="field">
                <label>Target</label>
                <input className="inp" placeholder="https://example.com or domain.com"
                  value={target} onChange={e=>setTarget(e.target.value)}
                  onKeyDown={e=>e.key==="Enter"&&startScan()} />
              </div>
              <div className="field">
                <label>Modules</label>
                <div className="chips">
                  {(["recon","web","network","ai"] as const).map(k=>(
                    <label key={k} className={`chip ${mods[k]?"on":""}`}>
                      <input type="checkbox" hidden checked={mods[k]}
                        onChange={e=>setMods(m=>({...m,[k]:e.target.checked}))}/>
                      {k}
                    </label>
                  ))}
                </div>
              </div>
              <button className={`btn ${scanStatus==="running"?"btn-running":"btn-primary"}`}
                onClick={startScan} disabled={scanStatus==="running"||!target.trim()||!argusOk}>
                {scanStatus==="running"?"⟳  Scanning...":"▶  Run Scan"}
              </button>
              {scanLines.length>0 && <Terminal lines={scanLines} status={scanStatus}/>}
              {scanStatus==="done"  && <div className="banner b-ok fade-in">✓ Scan complete — report saved to {settings.outputDir}</div>}
              {scanStatus==="error" && <div className="banner b-err fade-in">✗ Scan encountered errors — see output above</div>}
            </div>
          </div>
        )}

        {}
        {tab==="web" && (
          <div className="panel">
            <div className="panel-header">
              <h1>Web Pentest</h1>
              <p>Headers · SQLi · XSS · CSRF · Sensitive paths</p>
            </div>
            <div className="panel-body">
              {scanStatus==="running" && <div className="scan-progress"><div className="scan-progress-bar"/></div>}
              <div className="field">
                <label>Target URL</label>
                <input className="inp" placeholder="https://example.com"
                  value={target} onChange={e=>setTarget(e.target.value)} />
              </div>
              <button className={`btn ${scanStatus==="running"?"btn-running":"btn-primary"}`}
                onClick={startWeb} disabled={scanStatus==="running"||!target.trim()||!argusOk}>
                {scanStatus==="running"?"⟳  Testing...":"▶  Run Web Pentest"}
              </button>
              {scanLines.length>0 && <Terminal lines={scanLines} status={scanStatus}/>}
            </div>
          </div>
        )}

        {}
        {tab==="aitest" && (
          <div className="panel">
            <div className="panel-header">
              <h1>AI Red Team</h1>
              <p>Prompt injection · Jailbreak · System prompt exfiltration</p>
            </div>
            <div className="panel-body">
              {aiStatus==="running" && <div className="scan-progress"><div className="scan-progress-bar"/></div>}
              <div className="field">
                <label>AI Chat Endpoint</label>
                <input className="inp" placeholder="https://api.example.com/chat"
                  value={endpoint} onChange={e=>setEP(e.target.value)} />
              </div>
              <div className="info-box">
                Sends 19 automated attack payloads — prompt injection, jailbreaks,
                and system prompt exfiltration attempts.
              </div>
              <button className={`btn ${aiStatus==="running"?"btn-running":"btn-primary"}`}
                onClick={startAiTest} disabled={aiStatus==="running"||!endpoint.trim()||!argusOk}>
                {aiStatus==="running"?"⟳  Testing...":"▶  Run AI Red Team"}
              </button>
              {aiLines.length>0 && <Terminal lines={aiLines} status={aiStatus}/>}
            </div>
          </div>
        )}

        {}
        {tab==="qa" && (
          <div className="panel">
            <div className="panel-header">
              <h1>QA Compliance Scan</h1>
              <p>OWASP ASVS 4.0 · ISO/IEC 25010 · Automated quality assurance</p>
            </div>
            <div className="panel-body">
              {scanStatus==="running" && <div className="scan-progress"><div className="scan-progress-bar"/></div>}
              <div className="field">
                <label>Target URL</label>
                <input className="inp" placeholder="https://example.com"
                  value={target} onChange={e=>setTarget(e.target.value)} />
              </div>
              <div className="info-box">
                Runs <strong>OWASP ASVS 4.0</strong> and <strong>ISO 25010</strong> checks: TLS, rate limiting,
                error handling, caching, dependency disclosure, GraphQL introspection, API security, and more.
                Returns a compliance score 0–100.
              </div>
              <button className={`btn ${scanStatus==="running"?"btn-running":"btn-primary"}`}
                onClick={() => {
                  setMods({recon:false,web:false,network:false,ai:false});
                  invoke("run_scan",{
                    target:target.trim(), modules:"qa",
                    format:settings.defaultFormat, outputDir:settings.outputDir,
                    aiProvider:null, aiKey:null,
                  }).catch(()=>{});
                  startScan();
                }}
                disabled={scanStatus==="running"||!target.trim()||!argusOk}>
                {scanStatus==="running"?"⟳  Running QA Scan...":"▶  Run QA Compliance Scan"}
              </button>
              {scanLines.length>0 && <Terminal lines={scanLines} status={scanStatus}/>}
              {scanStatus==="done"  && <div className="banner b-ok fade-in">✓ QA scan complete — report saved to {settings.outputDir}</div>}
              {scanStatus==="error" && <div className="banner b-err fade-in">✗ QA scan encountered errors</div>}
            </div>
          </div>
        )}

        {}
        {tab==="tests" && <TestManager />}

        {}
        {tab==="terminal" && <TerminalPanel />}

        {}
        {tab==="dashboard" && <Dashboard />}

        {}
        {tab==="plugins" && <PluginsPanel />}

        {}
        {tab==="docs" && <DocsPanel />}

        {}
        {tab==="about" && (
          <div className="panel">
            <div className="panel-header">
              <h1>About</h1>
              <p>Open source security platform by Octarinox</p>
            </div>
            <div className="panel-body">
              <div className="about">
                <div className="about-eye">◉</div>
                <div className="about-name">ARGUS</div>
                <div className="about-ver">v3.0.0 · Open Source Security Platform</div>
                <div className="about-copy">Copyright © 2026 Octarinox · MIT License</div>
                <div className="about-links">
                  <div className="about-link-card">
                    <div className="about-link-icon">⬡</div>
                    <div>
                      <div className="about-link-title">OctaLab</div>
                      <div className="about-link-desc">Octarinox open source tools collection</div>
                      <button className="about-ext-btn" onClick={()=>invoke("open_link",{url:"https://github.com/Octarinox/Octar-Lab"})}>
                        github.com/Octarinox/Octar-Lab ↗
                      </button>
                    </div>
                  </div>
                  <div className="about-link-card">
                    <div className="about-link-icon">◈</div>
                    <div>
                      <div className="about-link-title">Argus Source Code</div>
                      <div className="about-link-desc">Star, fork, and contribute to Argus</div>
                      <button className="about-ext-btn" onClick={()=>invoke("open_link",{url:"https://github.com/Octarinox/argus"})}>
                        github.com/Octarinox/argus ↗
                      </button>
                    </div>
                  </div>
                </div>
              </div>
            </div>
          </div>
        )}

        {}
        {tab==="settings" && (
          <div className="panel">
            <div className="panel-header">
              <h1>Settings</h1>
              <p>AI providers · Output · Report format</p>
            </div>
            <div className="panel-body">
              <div className="settings-grid">
                <div className="settings-card">
                  <h3>AI Analysis <span className="hint">(optional)</span></h3>
                  <div className="field">
                    <label>Provider</label>
                    <select className="inp" value={settings.aiProvider}
                      onChange={e=>saveSetting({...settings,aiProvider:e.target.value})}>
                      <option value="">— disabled —</option>
                      <option value="anthropic">Anthropic (Claude)</option>
                      <option value="openai">OpenAI (GPT-4)</option>
                      <option value="groq">Groq (Llama)</option>
                    </select>
                  </div>
                  <div className="field">
                    <label>API Key</label>
                    <input className="inp" type="password" placeholder="sk-ant-... / sk-... / gsk_..."
                      value={settings.aiKey} onChange={e=>saveSetting({...settings,aiKey:e.target.value})} />
                  </div>
                  <div className="field">
                    <label>Model <span className="hint">(optional)</span></label>
                    <input className="inp" placeholder="llama-3.3-70b-versatile"
                      value={settings.aiModel} onChange={e=>saveSetting({...settings,aiModel:e.target.value})} />
                  </div>
                </div>
                <div className="settings-card">
                  <h3>Output</h3>
                  <div className="field">
                    <label>Output directory</label>
                    <input className="inp" placeholder="./argus_output"
                      value={settings.outputDir} onChange={e=>saveSetting({...settings,outputDir:e.target.value})} />
                  </div>
                  <div className="field">
                    <label>Report format</label>
                    <select className="inp" value={settings.defaultFormat}
                      onChange={e=>saveSetting({...settings,defaultFormat:e.target.value})}>
                      <option value="pdf">PDF</option>
                      <option value="docx">DOCX</option>
                      <option value="json">JSON only</option>
                    </select>
                  </div>
                </div>
              </div>
            </div>
          </div>
        )}
      </main>
    </div>
  );
}
