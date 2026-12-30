
from collections import Counter, defaultdict


def analyze_traffic(packets):
    protocols = Counter()
    source_ips = Counter()
    destination_ips = Counter()
    destination_ports = Counter()

    total_bytes = 0
    packets = packets or []

    for packet in packets:
        protocols[packet.get("protocol") or "OTHER"] += 1
        source_ips[packet.get("source") or "unknown"] += 1
        destination_ips[packet.get("destination") or "unknown"] += 1

        port = packet.get("destination_port")
        if port is not None:
            destination_ports[str(port)] += 1

        try:
            total_bytes += int(packet.get("size") or 0)
        except (TypeError, ValueError):
            pass

    return {
        "total_packets": len(packets),
        "total_bytes": total_bytes,
        "protocols": dict(protocols),
        "top_sources": dict(source_ips.most_common(10)),
        "top_destinations": dict(destination_ips.most_common(10)),
        "top_ports": dict(destination_ports.most_common(10)),
    }


def get_port_distribution(packets):
    distribution = defaultdict(int)

    for packet in packets or []:
        port = packet.get("destination_port")

        if port is not None:
            distribution[port] += 1

    return dict(distribution)
