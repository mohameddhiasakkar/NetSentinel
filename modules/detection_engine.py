
from collections import defaultdict


def detect_threats(packets):
    alerts = []

    source_packets = defaultdict(int)
    source_ports = defaultdict(set)
    source_destinations = defaultdict(set)

    for packet in packets:
        source = packet["source"]
        destination = packet["destination"]
        port = packet.get("destination_port")

        source_packets[source] += 1
        source_destinations[source].add(destination)

        if port is not None:
            source_ports[source].add(port)

    for source, count in source_packets.items():

        # Unusually high packet volume
        if count > 500:
            alerts.append({
                "severity": "HIGH",
                "source_ip": source,
                "description": (
                    f"High traffic volume: {count} packets from {source}"
                )
            })

        # Many different destination ports
        if len(source_ports[source]) > 20:
            alerts.append({
                "severity": "HIGH",
                "source_ip": source,
                "description": (
                    f"Possible port scanning: "
                    f"{len(source_ports[source])} destination ports contacted"
                )
            })

        # Many different destination hosts
        if len(source_destinations[source]) > 50:
            alerts.append({
                "severity": "MEDIUM",
                "source_ip": source,
                "description": (
                    f"Unusual network discovery activity: "
                    f"{len(source_destinations[source])} destinations contacted"
                )
            })

    # Sensitive service access
    sensitive_ports = {22, 23, 3389, 445, 5900}

    for packet in packets:
        port = packet.get("destination_port")

        if port in sensitive_ports:
            alerts.append({
                "severity": "LOW",
                "source_ip": packet["source"],
                "description": (
                    f"Connection to sensitive service port {port} "
                    f"on {packet['destination']}"
                )
            })

    return alerts
