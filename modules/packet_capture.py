
from scapy.all import sniff, IP, TCP, UDP, ICMP
from datetime import datetime, timezone


def capture_packets(interface=None, count=100, timeout=30):
    packets = []

    def process_packet(packet):
        if IP not in packet:
            return

        protocol = "OTHER"
        source_port = None
        destination_port = None
        tcp_flags = None

        if TCP in packet:
            protocol = "TCP"
            source_port = packet[TCP].sport
            destination_port = packet[TCP].dport
            tcp_flags = str(packet[TCP].flags)

        elif UDP in packet:
            protocol = "UDP"
            source_port = packet[UDP].sport
            destination_port = packet[UDP].dport

        elif ICMP in packet:
            protocol = "ICMP"

        packets.append({
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "source": packet[IP].src,
            "destination": packet[IP].dst,
            "protocol": protocol,
            "source_port": source_port,
            "destination_port": destination_port,
            "tcp_flags": tcp_flags,
            "size": len(packet)
        })

    sniff(
        iface=interface,
        prn=process_packet,
        count=count,
        timeout=timeout,
        store=False
    )

    return packets
