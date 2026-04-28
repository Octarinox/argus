from __future__ import annotations
import json
import os
import sqlite3
from datetime import datetime
from pathlib import Path
from typing import Optional

from argus.core.models import ScanResult, Finding, Severity, ScanStatus

DB_PATH = Path.home() / ".argus" / "history.db"

def _connect() -> sqlite3.Connection:
    DB_PATH.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(DB_PATH))
    conn.row_factory = sqlite3.Row
    conn.execute("""
        CREATE TABLE IF NOT EXISTS scans (
            id          INTEGER PRIMARY KEY AUTOINCREMENT,
            target      TEXT NOT NULL,
            modules     TEXT,
            status      TEXT,
            findings    TEXT,
            metadata    TEXT,
            summary     TEXT,
            started_at  TEXT,
            finished_at TEXT,
            report_path TEXT
        )
        CREATE TABLE IF NOT EXISTS plugins (
            name        TEXT PRIMARY KEY,
            version     TEXT,
            description TEXT,
            entry       TEXT,
            installed_at TEXT
        )
        INSERT INTO scans (target, modules, status, findings, metadata, summary, started_at, finished_at, report_path)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
    """, (
        result.target,
        ",".join(result.metadata.get("modules", [])),
        result.status.value,
        json.dumps([f.to_dict() for f in result.findings]),
        json.dumps(result.metadata),
        json.dumps(result.summary()),
        result.started_at.isoformat() if result.started_at else "",
        result.finished_at.isoformat() if result.finished_at else "",
        report_path,
    ))
    conn.commit()
    scan_id = cur.lastrowid
    conn.close()
    return scan_id

def list_scans(limit: int = 50) -> list[dict]:
    conn = _connect()
    rows = conn.execute(
        "SELECT id, target, status, summary, started_at, finished_at, report_path FROM scans ORDER BY id DESC LIMIT ?",
        (limit,)
    ).fetchall()
    conn.close()
    result = []
    for r in rows:
        summary = json.loads(r["summary"]) if r["summary"] else {}
        result.append({
            "id":          r["id"],
            "target":      r["target"],
            "status":      r["status"],
            "total":       summary.get("total", 0),
            "critical":    summary.get("by_severity", {}).get("critical", 0),
            "high":        summary.get("by_severity", {}).get("high", 0),
            "medium":      summary.get("by_severity", {}).get("medium", 0),
            "low":         summary.get("by_severity", {}).get("low", 0),
            "started_at":  r["started_at"],
            "finished_at": r["finished_at"],
            "report_path": r["report_path"],
        })
    return result

def get_scan(scan_id: int) -> Optional[ScanResult]:
    conn = _connect()
    row = conn.execute("SELECT * FROM scans WHERE id = ?", (scan_id,)).fetchone()
    conn.close()
    if not row:
        return None
    result = ScanResult(target=row["target"], status=ScanStatus(row["status"]))
    result.metadata = json.loads(row["metadata"]) if row["metadata"] else {}
    for fd in json.loads(row["findings"]) if row["findings"] else []:
        result.add_finding(Finding(
            title=fd["title"], severity=Severity(fd["severity"]),
            description=fd["description"], evidence=fd.get("evidence", ""),
            cve=fd.get("cve"), remediation=fd.get("remediation", ""),
            module=fd.get("module", ""),
        ))
    return result

def delete_scan(scan_id: int) -> bool:
    conn = _connect()
    conn.execute("DELETE FROM scans WHERE id = ?", (scan_id,))
    conn.commit()
    conn.close()
    return True

def get_stats() -> dict:
    conn = _connect()
    total   = conn.execute("SELECT COUNT(*) FROM scans").fetchone()[0]
    targets = conn.execute("SELECT COUNT(DISTINCT target) FROM scans").fetchone()[0]
    rows    = conn.execute("SELECT summary FROM scans").fetchall()
    conn.close()
    crit = high = med = low = 0
    for r in rows:
        try:
            s = json.loads(r[0])["by_severity"]
            crit += s.get("critical", 0)
            high += s.get("high", 0)
            med  += s.get("medium", 0)
            low  += s.get("low", 0)
        except Exception:
            pass
    return {
        "total_scans":   total,
        "total_targets": targets,
        "total_findings": crit + high + med + low,
        "critical": crit, "high": high, "medium": med, "low": low,
    }
