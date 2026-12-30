
from collections import defaultdict


DEFAULT_SENSITIVE_PORTS = {
    22: "SSH",
    23: "Telnet",
    445: "SMB",
    3389: "RDP",
    5900: "VNC",
}

_SEVERITY_RANK = {"HIGH": 0, "MEDIUM": 1, "LOW": 2}


def detect_threats(
    packets,
    volume_threshold=500,
    port_threshold=20,
    host_threshold=50,
    sensitive_ports=None,
):
    alerts = []
    source_packets = defaultdict(int)
    source_ports = defaultdict(set)
    source_destinations = defaultdict(set)
    sensitive_hits = defaultdict(int)
    watched_ports = dict(DEFAULT_SENSITIVE_PORTS)
    if sensitive_ports:
        watched_ports.update(sensitive_ports)

    volume_threshold = max(1, int(volume_threshold))
    port_threshold = max(1, int(port_threshold))
    host_threshold = max(1, int(host_threshold))

    for packet in packets or []:
        source = packet.get("source") or "unknown"
        destination = packet.get("destination") or "unknown"
        port = packet.get("destination_port")

        source_packets[source] += 1
        source_destinations[source].add(destination)

        if port is None:
            continue

        try:
            port = int(port)
        except (TypeError, ValueError):
            continue

        source_ports[source].add(port)
        if port in watched_ports:
            sensitive_hits[(source, destination, port)] += 1

    for source, count in source_packets.items():
        if count > volume_threshold:
            alerts.append({
                "severity": "HIGH",
                "source_ip": source,
                "description": f"High traffic volume: {count} packets from {source}",
            })

        port_count = len(source_ports[source])
        if port_count > port_threshold:
            alerts.append({
                "severity": "HIGH",
                "source_ip": source,
                "description": (
                    f"Possible port scanning: {port_count} destination ports "
                    f"contacted by {source}"
                ),
            })

        destination_count = len(source_destinations[source])
        if destination_count > host_threshold:
            alerts.append({
                "severity": "MEDIUM",
                "source_ip": source,
                "description": (
                    f"Unusual network discovery activity: {destination_count} "
                    f"destinations contacted by {source}"
                ),
            })

    for (source, destination, port), count in sensitive_hits.items():
        service = watched_ports[port]
        alerts.append({
            "severity": "LOW",
            "source_ip": source,
            "description": (
                f"{count} packet(s) to {service} port {port} on {destination}"
            ),
        })

    alerts.sort(key=lambda alert: _SEVERITY_RANK.get(alert["severity"], 9))
    return alerts
