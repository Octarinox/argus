

import { useState, useEffect, useRef } from "react";
import { invoke } from "@tauri-apps/api/core";
import { listen } from "@tauri-apps/api/event";

interface ScanEntry {
  id:number; target:string; status:string;
  total:number; critical:number; high:number; medium:number; low:number;
  started_at:string; finished_at:string; report_path:string;
}
interface ScanOutput { line:string; done:boolean; }

export default function Dashboard() {
  const [scans, setScans]     = useState<ScanEntry[]>([]);
  const [loading, setLoading] = useState(true);
  const [selected, setSel]    = useState<ScanEntry|null>(null);
  const [rerunning, setRR]    = useState(false);
  const [output, setOutput]   = useState<string[]>([]);
  const outputRef = useRef<HTMLDivElement>(null);

  useEffect(()=>{ load(); },[]);
  useEffect(()=>{ outputRef.current?.scrollTo(0,outputRef.current.scrollHeight); },[output]);

  async function load() {
    setLoading(true);
    try {

      const result = await invoke<string>("run_terminal_cmd_capture",{cmd:"argus history --limit 50"}).catch(()=>"");

      const h = await invoke<ScanEntry[]>("get_history").catch(()=>[]);
      setScans(h.length ? h : parseCLIHistory(result || ""));
    } catch {}
    setLoading(false);
  }

  function parseCLIHistory(output: string): ScanEntry[] {

    const lines = output.split("\n");
    const entries: ScanEntry[] = [];
    for (const line of lines) {
      const m = line.match(/(\d+)\s+(https?:\/\/\S+)\s+(done|failed)\s+(\d+)\s+(\d+)\s+(\d+)\s+(\d+)\s+(\d+)/);
      if (m) {
        entries.push({
          id: parseInt(m[1]), target: m[2], status: m[3],
          critical: parseInt(m[4]), high: parseInt(m[5]),
          medium: parseInt(m[6]), low: 0, total: parseInt(m[8]),
          started_at: "", finished_at: "", report_path: "",
        });
      }
    }
    return entries;
  }

  async function rerunScan(entry: ScanEntry) {
    setRR(true); setOutput([]);
    const ul = await listen<ScanOutput>("term-output", e=>{
      setOutput(p=>[...p, e.payload.line]);
      if (e.payload.done) { setRR(false); ul(); load(); }
    });
    invoke("run_terminal_cmd",{cmd:`argus scan --target ${entry.target} --format pdf`})
      .catch(()=>{ setRR(false); ul(); });
  }

  function severityBar(entry: ScanEntry) {
    const total = entry.total || 1;
    return (
      <div className="sev-bar">
        {entry.critical>0&&<div className="sev-seg sev-crit" style={{width:`${entry.critical/total*100}%`}} title={`Critical: ${entry.critical}`}/>}
        {entry.high>0&&<div className="sev-seg sev-high" style={{width:`${entry.high/total*100}%`}} title={`High: ${entry.high}`}/>}
        {entry.medium>0&&<div className="sev-seg sev-med" style={{width:`${entry.medium/total*100}%`}} title={`Medium: ${entry.medium}`}/>}
        {entry.low>0&&<div className="sev-seg sev-low" style={{width:`${entry.low/total*100}%`}} title={`Low: ${entry.low}`}/>}
      </div>
    );
  }

  const totalFindings = scans.reduce((a,s)=>a+s.total,0);
  const totalCrit     = scans.reduce((a,s)=>a+s.critical,0);
  const totalHigh     = scans.reduce((a,s)=>a+s.high,0);
  const uniqueTargets = new Set(scans.map(s=>s.target)).size;

  return (
    <div className="panel">
      <div className="panel-header">
        <h1>Dashboard</h1>
        <p>Scan history · Statistics · Re-run scans</p>
      </div>
      <div className="panel-body">

        {}
        {scans.length>0&&(
          <div className="stat-grid fade-in">
            {[
              {label:"Total Scans",    value:scans.length,    color:"var(--p)"},
              {label:"Targets",        value:uniqueTargets,   color:"var(--info)"},
              {label:"Total Findings", value:totalFindings,   color:"var(--warn)"},
              {label:"Critical",       value:totalCrit,       color:"var(--crit)"},
              {label:"High",           value:totalHigh,       color:"#e67e22"},
              {label:"Passed Scans",   value:scans.filter(s=>s.status==="done").length, color:"var(--ok)"},
            ].map(s=>(
              <div key={s.label} className="stat-card">
                <div className="stat-value" style={{color:s.color}}>{s.value}</div>
                <div className="stat-label">{s.label}</div>
              </div>
            ))}
          </div>
        )}

        <div style={{display:"flex",alignItems:"center",justifyContent:"space-between"}}>
          <span className="field-label">Scan History</span>
          <button className="term-action-btn" onClick={load}>↻ Refresh</button>
        </div>

        {loading&&<div className="tl sys" style={{padding:"20px 0"}}>Loading...</div>}

        {!loading&&scans.length===0&&(
          <div className="empty-state">
            <div className="empty-icon">◉</div>
            <div className="empty-title">No scan history yet</div>
            <div className="empty-sub">Run your first scan — it will appear here automatically</div>
            <div style={{marginTop:12,fontSize:11,color:"var(--dim)",fontFamily:"var(--mono)"}}>
              argus scan --target https:
            </div>
          </div>
        )}

        {!loading&&scans.length>0&&(
          <div className="history-list">
            {scans.map(s=>(
              <div key={s.id}
                className={`history-row ${selected?.id===s.id?"history-row-active":""}`}
                onClick={()=>setSel(selected?.id===s.id?null:s)}>
                <div className="history-id">#{s.id}</div>
                <div className="history-main">
                  <div className="history-target">{s.target}</div>
                  <div className="history-meta">
                    {s.started_at?.slice(0,16).replace("T"," ")||"—"} &nbsp;·&nbsp;
                    <span className={s.status==="done"?"ok-text":"err-text"}>{s.status}</span>
                    &nbsp;·&nbsp; {s.total} findings
                  </div>
                  {s.total>0&&severityBar(s)}
                </div>
                <div className="history-pills">
                  {s.critical>0&&<span className="pill pill-crit">CRIT {s.critical}</span>}
                  {s.high>0&&<span className="pill pill-high">HIGH {s.high}</span>}
                  {s.medium>0&&<span className="pill pill-med">MED {s.medium}</span>}
                </div>
                <div className="history-actions" onClick={e=>e.stopPropagation()}>
                  <button className="hist-btn" title="Re-run scan"
                    onClick={()=>rerunScan(s)} disabled={rerunning}>↺</button>
                </div>
              </div>
            ))}
          </div>
        )}

        {selected&&(
          <div className="scan-detail fade-in">
            <div className="scan-detail-title">Scan #{selected.id} — {selected.target}</div>
            <div className="scan-detail-grid">
              <div><span className="dl">Status</span><span className={selected.status==="done"?"ok-text":"err-text"}>{selected.status}</span></div>
              <div><span className="dl">Total</span>{selected.total}</div>
              <div><span className="dl">Critical</span><span style={{color:"var(--crit)"}}>{selected.critical}</span></div>
              <div><span className="dl">High</span><span style={{color:"#e67e22"}}>{selected.high}</span></div>
            </div>
            <div style={{display:"flex",gap:8,marginTop:10}}>
              <button className="btn btn-primary" style={{padding:"7px 16px",fontSize:12}}
                onClick={()=>rerunScan(selected)} disabled={rerunning}>
                {rerunning?"⟳ Running...":"↺ Re-run Scan"}
              </button>
            </div>
          </div>
        )}

        {output.length>0&&(
          <div className="terminal-wrap fade-in">
            <div className="terminal-titlebar">
              <div className="terminal-dots"><span className="tdot tdot-r"/><span className="tdot tdot-y"/><span className="tdot tdot-g"/></div>
              <span className="terminal-title">RE-SCAN OUTPUT</span>
              <span style={{fontSize:11,color:"var(--muted)"}}>{rerunning?"● LIVE":"✓ DONE"}</span>
            </div>
            <div className="terminal" ref={outputRef} style={{maxHeight:200}}>
              {output.map((l,i)=><div key={i} className="tl">{l}</div>)}
              {rerunning&&<div className="tl blink">█</div>}
            </div>
          </div>
        )}

        {}
        <div className="coming-soon-box">
          <div className="cs-title">🔜 Coming Soon to Dashboard</div>
          <div className="cs-grid" style={{gridTemplateColumns:"repeat(3,1fr)"}}>
            {[
              ["📈","Trend Analysis","Track vulnerability trends over time with charts"],
              ["🔄","Scheduled Scans","Auto-scan targets on a cron schedule"],
              ["📤","Export Center","Export history to CSV, JSON, or Splunk/SIEM format"],
            ].map(([icon,title,desc])=>(
              <div key={String(title)} className="cs-card">
                <span className="cs-icon">{icon}</span>
                <div className="cs-card-title">{title}</div>
                <div className="cs-card-desc">{desc}</div>
                <span className="cs-badge">Coming Soon</span>
              </div>
            ))}
          </div>
        </div>

      </div>
    </div>
  );
}
