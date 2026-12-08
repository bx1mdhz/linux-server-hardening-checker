#!/usr/bin/env python3
"""SQLite store for Linux Server Hardening Checker audits."""
import json
import sqlite3
from pathlib import Path

DB_PATH = Path(__file__).parent / "hardening.db"


def get_db(path=None):
    db_path = Path(path) if path else DB_PATH
    conn = sqlite3.connect(db_path)
    conn.execute(
        """CREATE TABLE IF NOT EXISTS audits (
               id INTEGER PRIMARY KEY AUTOINCREMENT,
               source TEXT, hostname TEXT, score INTEGER,
               passed INTEGER, warned INTEGER, failed INTEGER, na INTEGER,
               result_json TEXT,
               created_at TEXT DEFAULT (datetime('now')))"""
    )
    conn.commit()
    return conn


def save_audit(result, source, path=None):
    """Save an analyze_snapshot() result. Returns the new audit id."""
    conn = get_db(path)
    s = result["summary"]
    cur = conn.execute(
        "INSERT INTO audits (source, hostname, score, passed, warned,"
        " failed, na, result_json) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
        (source, s["hostname"], result["score"], s["pass"], s["warn"],
         s["fail"], s["na"], json.dumps(result)))
    conn.commit()
    audit_id = cur.lastrowid
    conn.close()
    return audit_id


def list_audits(limit=50, path=None):
    conn = get_db(path)
    rows = conn.execute(
        "SELECT id, source, hostname, score, passed, warned, failed, na,"
        " created_at FROM audits ORDER BY id DESC LIMIT ?",
        (limit,)).fetchall()
    conn.close()
    cols = ["id", "source", "hostname", "score", "passed", "warned",
            "failed", "na", "created_at"]
    return [dict(zip(cols, r)) for r in rows]


def get_audit(audit_id, path=None):
    conn = get_db(path)
    row = conn.execute(
        "SELECT id, source, hostname, score, passed, warned, failed, na,"
        " result_json, created_at FROM audits WHERE id=?",
        (audit_id,)).fetchone()
    conn.close()
    if not row:
        return None
    cols = ["id", "source", "hostname", "score", "passed", "warned",
            "failed", "na", "result_json", "created_at"]
    audit = dict(zip(cols, row))
    audit["result"] = json.loads(audit["result_json"])
    return audit


def stats(path=None):
    conn = get_db(path)
    total = conn.execute("SELECT COUNT(*) FROM audits").fetchone()[0]
    best = conn.execute("SELECT MAX(score) FROM audits").fetchone()[0]
    latest = conn.execute(
        "SELECT score FROM audits ORDER BY id DESC LIMIT 1").fetchone()
    conn.close()
    return {"total": total, "best_score": best,
            "latest_score": latest[0] if latest else None}
