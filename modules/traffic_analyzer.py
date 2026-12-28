
from collections import Counter, defaultdict


def analyze_traffic(packets):
    protocols = Counter()
    source_ips = Counter()
    destination_ips = Counter()
    destination_ports = Counter()

    total_bytes = 0

    for packet in packets:
        protocols[packet["protocol"]] += 1
        source_ips[packet["source"]] += 1
        destination_ips[packet["destination"]] += 1

        port = packet.get("destination_port")
        if port is not None:
            destination_ports[port] += 1

        total_bytes += packet["size"]

    return {
        "total_packets": len(packets),
        "total_bytes": total_bytes,
        "protocols": dict(protocols),
        "top_sources": dict(source_ips.most_common(10)),
        "top_destinations": dict(destination_ips.most_common(10)),
        "top_ports": dict(destination_ports.most_common(10))
    }


def get_port_distribution(packets):
    distribution = defaultdict(int)

    for packet in packets:
        port = packet.get("destination_port")

        if port is not None:
            distribution[port] += 1

    return dict(distribution)
