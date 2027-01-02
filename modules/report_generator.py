"""Build and safely export NetSentinel JSON reports."""

import json
import os
import re
import tempfile
from datetime import datetime, timezone
from pathlib import Path

from database.data_paths import ensure_private_directory, ensure_private_file, get_data_dir


def generate_report(scan_results, traffic_stats, alerts):
    scan_results = scan_results or []
    traffic_stats = traffic_stats or {}
    alerts = alerts or []

    if not isinstance(scan_results, list):
        raise ValueError("Scan results must be a list.")
    if not isinstance(traffic_stats, dict):
        raise ValueError("Traffic statistics must be an object.")
    if not isinstance(alerts, list):
        raise ValueError("Alerts must be a list.")

    return {
        "project": "NetSentinel",
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "network_scan": scan_results,
        "traffic_analysis": traffic_stats,
        "security_alerts": alerts,
        "summary": {
            "discovered_hosts": len(scan_results),
            "captured_packets": traffic_stats.get("total_packets", 0),
            "total_alerts": len(alerts),
            "high_alerts": sum(
                1 for alert in alerts
                if isinstance(alert, dict) and alert.get("severity") == "HIGH"
            ),
        },
    }


def export_report(report, filename="netsentinel_report.json"):
    if not isinstance(report, dict):
        raise ValueError("Report must be a JSON object.")

    requested_name = Path(str(filename)).name
    safe_name = re.sub(r"[^A-Za-z0-9_.-]", "_", requested_name)
    if not safe_name or safe_name in {".", ".."}:
        raise ValueError("A valid report filename is required.")
    if not safe_name.lower().endswith(".json"):
        safe_name += ".json"

    output_dir = get_data_dir() / "reports"
    output_dir.mkdir(parents=True, exist_ok=True)
    ensure_private_directory(output_dir)
    output_path = output_dir / safe_name
    serialized = json.dumps(report, indent=4, ensure_ascii=False, allow_nan=False)

    temporary_path = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="w", encoding="utf-8", dir=output_dir,
            prefix=f".{safe_name}.", suffix=".tmp", delete=False
        ) as temporary_file:
            temporary_path = Path(temporary_file.name)
            temporary_file.write(serialized)
            temporary_file.flush()
            os.fsync(temporary_file.fileno())
        os.replace(temporary_path, output_path)
        ensure_private_file(output_path)
    except (OSError, TypeError, ValueError) as error:
        if temporary_path is not None:
            temporary_path.unlink(missing_ok=True)
        raise RuntimeError(f"Could not export report: {error}") from error

    return str(output_path)
