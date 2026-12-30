
from datetime import datetime, timezone
from pathlib import Path


def list_interfaces():
    sys_net = Path("/sys/class/net")
    if sys_net.is_dir():
        names = sorted(
            entry.name for entry in sys_net.iterdir()
            if entry.name != "lo"
        )
        if names:
            return names

    try:
        from scapy.all import get_if_list
    except ImportError:
        return []

    return [name for name in get_if_list() if name != "lo"]


_PROTOCOLS = {
    "all": "ip",
    "tcp": "tcp",
    "udp": "udp",
    "icmp": "icmp",
}


def capture_packets(interface=None, count=100, timeout=30, protocol="all", port=None):
    try:
        from scapy.all import ICMP, IP, TCP, UDP, sniff
        from scapy.error import Scapy_Exception
    except ImportError as exc:
        raise RuntimeError(
            "Scapy is not installed. Install the project requirements, then capture again."
        ) from exc

    packets = []
    count = max(1, min(int(count), 10000))
    timeout = max(1, min(int(timeout), 300))
    iface = (interface or "").strip() or None
    bpf = _PROTOCOLS.get((protocol or "all").lower(), "ip")
    if port not in (None, "", 0):
        port_number = int(port)
        if port_number < 1 or port_number > 65535:
            raise ValueError("Port filter must be between 1 and 65535.")
        bpf = f"{bpf} and port {port_number}"

    def process_packet(packet):
        if IP not in packet:
            return

        protocol = "OTHER"
        source_port = None
        destination_port = None
        tcp_flags = None

        if TCP in packet:
            protocol = "TCP"
            source_port = int(packet[TCP].sport)
            destination_port = int(packet[TCP].dport)
            tcp_flags = str(packet[TCP].flags)
        elif UDP in packet:
            protocol = "UDP"
            source_port = int(packet[UDP].sport)
            destination_port = int(packet[UDP].dport)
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
            "size": len(packet),
        })

    try:
        sniff(
            iface=iface,
            filter=bpf,
            prn=process_packet,
            count=count,
            timeout=timeout,
            store=False,
        )
    except PermissionError as exc:
        raise PermissionError(
            "Packet capture needs permission to open the interface. "
            "Run the app with CAP_NET_RAW, or as root."
        ) from exc
    except Scapy_Exception as exc:
        raise RuntimeError(f"Packet capture failed: {exc}") from exc
    except OSError as exc:
        raise RuntimeError(
            f"Could not capture on {iface or 'the default interface'}: {exc}"
        ) from exc

    return packets
