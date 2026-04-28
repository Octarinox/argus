from __future__ import annotations
import importlib
import json
import os
import subprocess
import sys
from datetime import datetime
from pathlib import Path
from typing import Optional

PLUGIN_DIR = Path.home() / ".argus" / "plugins"
REGISTRY_URL = "https://raw.githubusercontent.com/Octarinox/argus/main/plugins/registry.json"

BUILTIN_REGISTRY = {
    "nuclei-integration": {
        "version":     "1.0.0",
        "description": "Run Nuclei templates as an Argus module",
        "repo":        "https://github.com/Octarinox/argus-plugin-nuclei",
        "pip":         "argus-plugin-nuclei",
    },
    "shodan-deep": {
        "version":     "1.0.0",
        "description": "Deep Shodan scan with API key support",
        "repo":        "https://github.com/Octarinox/argus-plugin-shodan",
        "pip":         "argus-plugin-shodan",
    },
    "slack-notify": {
        "version":     "1.0.0",
        "description": "Send scan results to Slack channel",
        "repo":        "https://github.com/Octarinox/argus-plugin-slack",
        "pip":         "argus-plugin-slack",
    },
    "pdf-custom": {
        "version":     "1.0.0",
        "description": "Custom branded PDF report templates",
        "repo":        "https://github.com/Octarinox/argus-plugin-pdf",
        "pip":         "argus-plugin-pdf",
    },
}

def _get_db():
    from argus.modules.dashboard.store import _connect
    return _connect()

def _fetch_registry() -> dict:
    try:
        import httpx
        r = httpx.get(REGISTRY_URL, timeout=5)
        return r.json()
    except Exception:
        return BUILTIN_REGISTRY

def list_available() -> dict:
    return _fetch_registry()

def list_installed() -> list[dict]:
    conn = _get_db()
    rows = conn.execute("SELECT * FROM plugins ORDER BY installed_at DESC").fetchall()
    conn.close()
    return [dict(r) for r in rows]

def install(name: str) -> tuple[bool, str]:
    registry = _fetch_registry()
    if name not in registry:
        return False, f"Plugin '{name}' not found in registry. Run 'argus plugin list' to see available plugins."

    info = registry[name]
    pip_pkg = info.get("pip", f"argus-plugin-{name}")

    try:
        subprocess.check_call([
            sys.executable, "-m", "pip", "install", pip_pkg,
            "--quiet", "--break-system-packages"
        ])
    except subprocess.CalledProcessError:
        repo = info.get("repo", "")
        if repo:
            try:
                subprocess.check_call([
                    sys.executable, "-m", "pip", "install",
                    f"git+{repo}", "--quiet"
                ])
            except Exception as e:
                return False, f"Install failed: {e}"
        else:
            return False, f"Install failed for {pip_pkg}"

    conn = _get_db()
    conn.execute("""
        INSERT OR REPLACE INTO plugins (name, version, description, entry, installed_at)
        VALUES (?, ?, ?, ?, ?)
    try:
        mod = importlib.import_module(f"argus_plugin_{name.replace('-','_')}")
        if hasattr(mod, "run"):
            import asyncio
            return asyncio.run(mod.run(config, result))
    except ImportError:
        pass
    return result
