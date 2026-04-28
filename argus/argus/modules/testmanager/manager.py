from __future__ import annotations
import json
import uuid
from datetime import datetime
from pathlib import Path
from typing import Optional
import sqlite3

DB_PATH = Path.home() / ".argus" / "testcases.db"

def _connect() -> sqlite3.Connection:
    DB_PATH.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(DB_PATH))
    conn.row_factory = sqlite3.Row
    conn.executescript("""
        CREATE TABLE IF NOT EXISTS test_suites (
            id          TEXT PRIMARY KEY,
            name        TEXT NOT NULL,
            description TEXT,
            target      TEXT,
            tags        TEXT,
            created_at  TEXT,
            updated_at  TEXT
        );
        CREATE TABLE IF NOT EXISTS test_cases (
            id          TEXT PRIMARY KEY,
            suite_id    TEXT,
            name        TEXT NOT NULL,
            description TEXT,
            type        TEXT,
            steps       TEXT,
            expected    TEXT,
            tags        TEXT,
            status      TEXT DEFAULT 'pending',
            last_run    TEXT,
            last_result TEXT,
            created_at  TEXT,
            FOREIGN KEY (suite_id) REFERENCES test_suites(id)
        );
        CREATE TABLE IF NOT EXISTS test_runs (
            id          TEXT PRIMARY KEY,
            suite_id    TEXT,
            target      TEXT,
            status      TEXT,
            results     TEXT,
            security    TEXT,
            compliance  TEXT,
            started_at  TEXT,
            finished_at TEXT,
            report_path TEXT
        );
        CREATE TABLE IF NOT EXISTS git_hooks (
            id          TEXT PRIMARY KEY,
            repo_url    TEXT,
            branch      TEXT,
            suite_id    TEXT,
            secret      TEXT,
            created_at  TEXT
        );
        INSERT INTO test_suites (id,name,description,target,tags,created_at,updated_at)
        VALUES (:id,:name,:description,:target,:tags,:created_at,:updated_at)
        INSERT INTO test_cases
        (id,suite_id,name,description,type,steps,expected,tags,status,last_run,last_result,created_at)
        VALUES (:id,:suite_id,:name,:description,:type,:steps,:expected,:tags,:status,:last_run,:last_result,:created_at)
        UPDATE test_cases SET status=?, last_run=?, last_result=? WHERE id=?
        INSERT INTO test_runs (id,suite_id,target,status,results,security,compliance,started_at,finished_at,report_path)
        VALUES (?,?,?,?,?,?,?,?,?,?)
        INSERT INTO git_hooks (id,repo_url,branch,suite_id,secret,created_at)
        VALUES (:id,:repo_url,:branch,:suite_id,:secret,:created_at)
    """, hook)
    conn.commit()
    conn.close()
    return hook

def list_git_hooks() -> list[dict]:
    conn = _connect()
    rows = conn.execute("SELECT * FROM git_hooks").fetchall()
    conn.close()
    return [dict(r) for r in rows]
