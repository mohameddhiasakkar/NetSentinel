
import sqlite3
import json
from pathlib import Path
from datetime import datetime, timezone

DB_PATH = Path(__file__).resolve().parent / "netsentinel.db"


def get_connection():
    connection = sqlite3.connect(DB_PATH)
    connection.row_factory = sqlite3.Row
    return connection


def initialize_database():
    with get_connection() as conn:
        conn.executescript("""
            CREATE TABLE IF NOT EXISTS scans (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                target TEXT NOT NULL,
                results TEXT NOT NULL,
                created_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS traffic (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                packets TEXT NOT NULL,
                statistics TEXT NOT NULL,
                created_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS alerts (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                severity TEXT NOT NULL,
                description TEXT NOT NULL,
                source_ip TEXT,
                created_at TEXT NOT NULL
            );
        """)


def save_scan(target, results):
    with get_connection() as conn:
        conn.execute(
            "INSERT INTO scans (target, results, created_at) VALUES (?, ?, ?)",
            (target, json.dumps(results), datetime.now(timezone.utc).isoformat())
        )


def save_traffic(packets, statistics):
    with get_connection() as conn:
        conn.execute(
            "INSERT INTO traffic (packets, statistics, created_at) VALUES (?, ?, ?)",
            (
                json.dumps(packets),
                json.dumps(statistics),
                datetime.now(timezone.utc).isoformat()
            )
        )


def save_alert(severity, description, source_ip=None):
    with get_connection() as conn:
        conn.execute(
            """INSERT INTO alerts
               (severity, description, source_ip, created_at)
               VALUES (?, ?, ?, ?)""",
            (
                severity,
                description,
                source_ip,
                datetime.now(timezone.utc).isoformat()
            )
        )


def get_recent_scans(limit=20):
    with get_connection() as conn:
        return [dict(row) for row in conn.execute(
            "SELECT * FROM scans ORDER BY id DESC LIMIT ?", (limit,)
        ).fetchall()]


def get_recent_alerts(limit=50):
    with get_connection() as conn:
        return [dict(row) for row in conn.execute(
            "SELECT * FROM alerts ORDER BY id DESC LIMIT ?", (limit,)
        ).fetchall()]


def get_summary():
    with get_connection() as conn:
        scans = conn.execute("SELECT COUNT(*) AS n FROM scans").fetchone()["n"]
        traffic = conn.execute("SELECT COUNT(*) AS n FROM traffic").fetchone()["n"]
        alerts = conn.execute("SELECT COUNT(*) AS n FROM alerts").fetchone()["n"]
        severities = {
            row["severity"]: row["n"]
            for row in conn.execute(
                """SELECT severity, COUNT(*) AS n
                   FROM alerts
                   GROUP BY severity"""
            )
        }

    return {
        "scans": scans,
        "traffic_runs": traffic,
        "alerts": alerts,
        "high": severities.get("HIGH", 0),
        "medium": severities.get("MEDIUM", 0),
        "low": severities.get("LOW", 0),
    }
