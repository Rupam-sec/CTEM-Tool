#!/usr/bin/env python3
"""
db.py
-----
Thin SQLite layer for CTEM-Lite. One file, no ORM, so it's easy to inspect
with `sqlite3 ctem.db`. All writes are upserts keyed on natural identifiers
(project+host, project+host+port, etc.) so repeated pipeline runs merge
instead of duplicating rows.
"""
import json
import sqlite3
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path

from config import DB_PATH

SCHEMA = """
CREATE TABLE IF NOT EXISTS projects (
    name TEXT PRIMARY KEY,
    root_domain TEXT,
    created_at TEXT
);

CREATE TABLE IF NOT EXISTS assets (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    project TEXT NOT NULL,
    host TEXT NOT NULL,
    ip TEXT,
    source TEXT,
    first_seen TEXT,
    last_seen TEXT,
    UNIQUE(project, host)
);

CREATE TABLE IF NOT EXISTS ports (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    project TEXT NOT NULL,
    host TEXT NOT NULL,
    port INTEGER NOT NULL,
    protocol TEXT DEFAULT 'tcp',
    service TEXT,
    product TEXT,
    version TEXT,
    last_seen TEXT,
    UNIQUE(project, host, port, protocol)
);

CREATE TABLE IF NOT EXISTS http_services (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    project TEXT NOT NULL,
    url TEXT NOT NULL,
    host TEXT,
    status_code INTEGER,
    title TEXT,
    webserver TEXT,
    tech TEXT,
    last_seen TEXT,
    UNIQUE(project, url)
);

CREATE TABLE IF NOT EXISTS findings (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    project TEXT NOT NULL,
    host TEXT,
    source TEXT NOT NULL,       -- 'nuclei' | 'gvm'
    name TEXT,
    severity TEXT,
    severity_score REAL,
    cve TEXT,
    matched_at TEXT,
    description TEXT,
    raw_json TEXT,
    last_seen TEXT,
    UNIQUE(project, host, source, name, matched_at)
);

CREATE TABLE IF NOT EXISTS risk_scores (
    project TEXT PRIMARY KEY,
    score REAL,
    grade TEXT,
    breakdown_json TEXT,
    computed_at TEXT
);
"""


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


@contextmanager
def get_conn():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    try:
        yield conn
        conn.commit()
    finally:
        conn.close()


def init_db():
    with get_conn() as conn:
        conn.executescript(SCHEMA)


def clear_project_scan_data(project: str):
    with get_conn() as conn:
        for table in ("assets", "ports", "http_services", "findings", "risk_scores"):
            conn.execute(f"DELETE FROM {table} WHERE project=?", (project,))


def upsert_asset(project: str, host: str, ip: str = "", source: str = ""):
    now = _now()
    with get_conn() as conn:
        conn.execute(
            """INSERT INTO assets (project, host, ip, source, first_seen, last_seen)
               VALUES (?, ?, ?, ?, ?, ?)
               ON CONFLICT(project, host) DO UPDATE SET
                 ip=COALESCE(NULLIF(excluded.ip, ''), assets.ip),
                 last_seen=excluded.last_seen""",
            (project, host, ip, source, now, now),
        )


def upsert_port(project: str, host: str, port: int, protocol: str = "tcp",
                 service: str = "", product: str = "", version: str = ""):
    now = _now()
    with get_conn() as conn:
        conn.execute(
            """INSERT INTO ports (project, host, port, protocol, service, product, version, last_seen)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?)
               ON CONFLICT(project, host, port, protocol) DO UPDATE SET
                 service=excluded.service, product=excluded.product,
                 version=excluded.version, last_seen=excluded.last_seen""",
            (project, host, port, protocol, service, product, version, now),
        )


def upsert_http_service(project: str, url: str, host: str = "", status_code=None,
                         title: str = "", webserver: str = "", tech: str = ""):
    now = _now()
    with get_conn() as conn:
        conn.execute(
            """INSERT INTO http_services (project, url, host, status_code, title, webserver, tech, last_seen)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?)
               ON CONFLICT(project, url) DO UPDATE SET
                 status_code=excluded.status_code, title=excluded.title,
                 webserver=excluded.webserver, tech=excluded.tech, last_seen=excluded.last_seen""",
            (project, url, host, status_code, title, webserver, tech, now),
        )


def upsert_finding(project: str, source: str, name: str, severity: str = "",
                    severity_score: float = 0.0, host: str = "", cve: str = "",
                    matched_at: str = "", description: str = "", raw: dict = None):
    now = _now()
    with get_conn() as conn:
        conn.execute(
            """INSERT INTO findings
               (project, host, source, name, severity, severity_score, cve, matched_at, description, raw_json, last_seen)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
               ON CONFLICT(project, host, source, name, matched_at) DO UPDATE SET
                 severity=excluded.severity, severity_score=excluded.severity_score,
                 description=excluded.description, raw_json=excluded.raw_json,
                 last_seen=excluded.last_seen""",
            (project, host, source, name, severity, severity_score, cve, matched_at,
             description, json.dumps(raw or {}), now),
        )


def save_risk_score(project: str, score: float, grade: str, breakdown: dict):
    with get_conn() as conn:
        conn.execute(
            """INSERT INTO risk_scores (project, score, grade, breakdown_json, computed_at)
               VALUES (?, ?, ?, ?, ?)
               ON CONFLICT(project) DO UPDATE SET
                 score=excluded.score, grade=excluded.grade,
                 breakdown_json=excluded.breakdown_json, computed_at=excluded.computed_at""",
            (project, score, grade, json.dumps(breakdown), _now()),
        )


def get_project_snapshot(project: str) -> dict:
    """Everything known about a project, for report/AI generation."""
    with get_conn() as conn:
        assets = [dict(r) for r in conn.execute(
            "SELECT * FROM assets WHERE project=? ORDER BY host", (project,))]
        ports = [dict(r) for r in conn.execute(
            "SELECT * FROM ports WHERE project=? ORDER BY host, port", (project,))]
        http_services = [dict(r) for r in conn.execute(
            "SELECT * FROM http_services WHERE project=? ORDER BY host", (project,))]
        findings = [dict(r) for r in conn.execute(
            "SELECT * FROM findings WHERE project=? ORDER BY severity_score DESC", (project,))]
        risk = conn.execute(
            "SELECT * FROM risk_scores WHERE project=?", (project,)).fetchone()
        proj = conn.execute(
            "SELECT * FROM projects WHERE name=?", (project,)).fetchone()

    return {
        "project": dict(proj) if proj else {"name": project},
        "assets": assets,
        "ports": ports,
        "http_services": http_services,
        "findings": findings,
        "risk_score": dict(risk) if risk else None,
    }


if __name__ == "__main__":
    init_db()
    print(f"Initialized database at {DB_PATH}")
