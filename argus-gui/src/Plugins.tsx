import { useState } from "react";
import { invoke } from "@tauri-apps/api/core";

const PLUGIN_TEMPLATE = `from argus.core.models import Finding, Severity

async def run(config, result):
    result.add_finding(Finding(
        title="My custom finding",
        severity=Severity.MEDIUM,
        description="Found by my plugin",
        module="myplugin",
    ))
    return result`;

const SETUP_CFG = `[metadata]
name = argus-plugin-myplugin
version = 1.0.0
author = Your Name

[options]
packages = argus_plugin_myplugin
install_requires = argus-sec`;

export default function PluginsPanel() {
  const [repoUrl, setRepoUrl]   = useState("");
  const [busy, setBusy]         = useState(false);
  const [msg, setMsg]           = useState<{text:string;ok:boolean}|null>(null);
  const [copied, setCopied]     = useState<string|null>(null);

  async function installFromUrl() {
    if (!repoUrl.trim()) return;
    setBusy(true); setMsg(null);
    try {
      const cmd = repoUrl.startsWith("http")
        ? `pip install git+${repoUrl} --break-system-packages`
        : `argus plugin install ${repoUrl}`;
      await invoke("run_terminal_cmd", { cmd });
      setMsg({ text: `Plugin installed from: ${repoUrl}`, ok: true });
      setRepoUrl("");
    } catch(e) {
      setMsg({ text: `Failed: ${e}`, ok: false });
    }
    setBusy(false);
  }

  async function copy(code: string, key: string) {
    await navigator.clipboard.writeText(code).catch(() => {});
    setCopied(key);
    setTimeout(() => setCopied(null), 1500);
  }

  return (
    <div className="panel">
      <div className="panel-header">
        <h1>Plugins</h1>
        <p>
          Install community plugins or build your own ·{" "}
          <button className="inline-link" onClick={() => invoke("open_link", { url: "https://github.com/Octarinox/Octar-Lab" })}>
            OctaLab ↗
          </button>
        </p>
      </div>
      <div className="panel-body">

        <div className="tm-form">
          <div className="field-label">ADD PLUGIN</div>
          <div style={{ display: "flex", gap: 8 }}>
            <input
              className="inp"
              style={{ flex: 1 }}
              placeholder="https://github.com/user/argus-plugin-xyz  or  plugin-name"
              value={repoUrl}
              onChange={e => setRepoUrl(e.target.value)}
              onKeyDown={e => e.key === "Enter" && installFromUrl()}
            />
            <button className="btn-install" onClick={installFromUrl} disabled={busy || !repoUrl.trim()}>
              {busy ? "⟳" : "Install"}
            </button>
          </div>
          <div style={{ fontSize: 11, color: "var(--dim)" }}>
            Paste a GitHub URL or a plugin name · CLI: <code style={{ color: "var(--p)" }}>argus plugin install nuclei-integration</code>
          </div>
        </div>

        {msg && (
          <div className={`banner ${msg.ok ? "b-ok" : "b-err"} fade-in`}>
            {msg.ok ? "✓" : "✗"} {msg.text}
          </div>
        )}

        <div className="doc-section fade-in">
          <div className="doc-section-heading">How to install a plugin</div>
          <div className="doc-section-body">
            {[
              ["1", "Find a plugin on GitHub — any repo named argus-plugin-*"],
              ["2", "Paste the GitHub URL above and click Install"],
              ["3", "Or install via CLI: argus plugin install <name>"],
              ["4", "Use in scans: argus scan --target example.com --modules <plugin-name>"],
            ].map(([num, text]) => (
              <div key={num} className="install-step">
                <span className="install-step-num">{num}</span>
                <span className="install-step-text">{text}</span>
              </div>
            ))}
          </div>
        </div>

        <div className="doc-section fade-in">
          <div className="doc-section-heading">
            Build your own plugin
            <button className="copy-btn" onClick={() => invoke("open_link", { url: "https://github.com/Octarinox/Octar-Lab" })}>
              OctaLab ↗
            </button>
          </div>
          <div className="doc-section-body">
            <p className="doc-text">→ Create a Python package named <code style={{ color: "var(--p)" }}>argus_plugin_yourname</code></p>
            <p className="doc-text">→ Export one async function: <code style={{ color: "var(--p)" }}>run(config, result)</code></p>
            <p className="doc-text">→ Add findings to result and return it</p>
            <p className="doc-text">→ Install locally: <code style={{ color: "var(--p)" }}>pip install -e .</code></p>
            <p className="doc-text">→ Publish to PyPI as <code style={{ color: "var(--p)" }}>argus-plugin-yourname</code> to share with the community</p>
          </div>
        </div>

        <div className="doc-section fade-in">
          <div className="doc-section-heading">
            Plugin code template
            <button className="copy-btn" onClick={() => copy(PLUGIN_TEMPLATE, "plugin")}>
              {copied === "plugin" ? "✓ Copied" : "Copy"}
            </button>
          </div>
          <pre className="code-block">{PLUGIN_TEMPLATE}</pre>
        </div>

        <div className="doc-section fade-in">
          <div className="doc-section-heading">
            setup.cfg
            <button className="copy-btn" onClick={() => copy(SETUP_CFG, "setup")}>
              {copied === "setup" ? "✓ Copied" : "Copy"}
            </button>
          </div>
          <pre className="code-block">{SETUP_CFG}</pre>
        </div>

        <div className="doc-section fade-in">
          <div className="doc-section-heading">Local install and test</div>
          <div className="doc-section-body">
            {[
              "mkdir argus_plugin_myplugin && cd argus_plugin_myplugin",
              "pip install -e .",
              "argus scan --target https://example.com --modules myplugin",
            ].map((cmd, i) => (
              <code key={i} className="doc-cmd">{cmd}</code>
            ))}
          </div>
        </div>

      </div>
    </div>
  );
}
