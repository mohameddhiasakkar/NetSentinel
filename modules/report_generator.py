
import json
from datetime import datetime, timezone
from pathlib import Path


def generate_report(scan_results, traffic_stats, alerts):
    scan_results = scan_results or []
    traffic_stats = traffic_stats or {}
    alerts = alerts or []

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
            "high_alerts": sum(1 for alert in alerts if alert.get("severity") == "HIGH"),
        },
    }


def export_report(report, filename="netsentinel_report.json"):
    output_dir = Path("reports")
    output_dir.mkdir(exist_ok=True)

    output_path = output_dir / filename

    output_path.write_text(
        json.dumps(report, indent=4),
        encoding="utf-8"
    )

    return str(output_path)
