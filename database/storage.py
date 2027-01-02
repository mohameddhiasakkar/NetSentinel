"""SQLite persistence helpers for NetSentinel."""

import json
import sqlite3
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path

from database.data_paths import ensure_private_file, get_data_dir

DB_PATH = get_data_dir() / "netsentinel.db"
LEGACY_DB_PATH = Path(__file__).resolve().parent / "netsentinel.db"


def _migrate_legacy_database():
    """Copy an older project-folder database into this user's private data folder."""
    if DB_PATH.exists() or not LEGACY_DB_PATH.is_file():
        return
    source = sqlite3.connect(str(LEGACY_DB_PATH))
    destination = sqlite3.connect(str(DB_PATH))
    try:
        source.backup(destination)
    finally:
        destination.close()
        source.close()
    ensure_private_file(DB_PATH)


@contextmanager
def get_connection():
    """Yield a connection and guarantee commit/rollback and closure."""
    DB_PATH.parent.mkdir(parents=True, exist_ok=True)
    connection = sqlite3.connect(DB_PATH, timeout=10)
    connection.row_factory = sqlite3.Row
    try:
        yield connection
        connection.commit()
    except Exception:
        connection.rollback()
        raise
    finally:
        connection.close()
        ensure_private_file(DB_PATH)


def _json_text(value, field_name):
    try:
        return json.dumps(value, ensure_ascii=False, allow_nan=False)
    except (TypeError, ValueError) as error:
        raise ValueError(f"{field_name} must contain valid JSON-compatible data.") from error


def _limit(value, default):
    if isinstance(value, bool):
        raise ValueError("Limit must be a positive integer.")
    try:
        parsed = int(value)
    except (TypeError, ValueError) as error:
        raise ValueError("Limit must be a positive integer.") from error
    if parsed < 1:
        raise ValueError("Limit must be a positive integer.")
    return min(parsed, 500)


def initialize_database():
    _migrate_legacy_database()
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
    if not isinstance(target, str) or not target.strip():
        raise ValueError("Scan target must be a non-empty string.")
    if not isinstance(results, list):
        raise ValueError("Scan results must be a list.")
    with get_connection() as conn:
        conn.execute(
            "INSERT INTO scans (target, results, created_at) VALUES (?, ?, ?)",
            (target.strip(), _json_text(results, "Scan results"),
             datetime.now(timezone.utc).isoformat())
        )


def save_traffic(packets, statistics):
    if not isinstance(packets, list) or not isinstance(statistics, dict):
        raise ValueError("Packets must be a list and statistics must be an object.")
    with get_connection() as conn:
        conn.execute(
            "INSERT INTO traffic (packets, statistics, created_at) VALUES (?, ?, ?)",
            (_json_text(packets, "Packets"), _json_text(statistics, "Statistics"),
             datetime.now(timezone.utc).isoformat())
        )


def save_alert(severity, description, source_ip=None):
    if not isinstance(severity, str) or not severity.strip():
        raise ValueError("Alert severity must be a non-empty string.")
    if not isinstance(description, str) or not description.strip():
        raise ValueError("Alert description must be a non-empty string.")
    if source_ip is not None and not isinstance(source_ip, str):
        raise ValueError("Alert source IP must be a string or None.")
    with get_connection() as conn:
        conn.execute(
            """INSERT INTO alerts
               (severity, description, source_ip, created_at)
               VALUES (?, ?, ?, ?)""",
            (severity.strip().upper(), description.strip(), source_ip,
             datetime.now(timezone.utc).isoformat())
        )



def save_alerts(alerts):
    """Persist a batch of alerts atomically."""
    if not isinstance(alerts, list):
        raise ValueError("Alerts must be a list.")

    rows = []
    timestamp = datetime.now(timezone.utc).isoformat()
    for alert in alerts:
        if not isinstance(alert, dict):
            raise ValueError("Each alert must be an object.")
        severity = alert.get("severity")
        description = alert.get("description")
        source_ip = alert.get("source_ip")
        if not isinstance(severity, str) or not severity.strip():
            raise ValueError("Alert severity must be a non-empty string.")
        if not isinstance(description, str) or not description.strip():
            raise ValueError("Alert description must be a non-empty string.")
        if source_ip is not None and not isinstance(source_ip, str):
            raise ValueError("Alert source IP must be a string or None.")
        rows.append((severity.strip().upper(), description.strip(), source_ip, timestamp))

    if not rows:
        return 0

    with get_connection() as conn:
        conn.executemany(
            """INSERT INTO alerts
               (severity, description, source_ip, created_at)
               VALUES (?, ?, ?, ?)""",
            rows,
        )
    return len(rows)

def get_recent_scans(limit=20):
    limit = _limit(limit, 20)
    with get_connection() as conn:
        return [dict(row) for row in conn.execute(
            "SELECT * FROM scans ORDER BY id DESC LIMIT ?", (limit,)
        ).fetchall()]


def get_recent_alerts(limit=50):
    limit = _limit(limit, 50)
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
