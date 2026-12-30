
import re
import subprocess
import ipaddress
import xml.etree.ElementTree as ET


_PORT_LIST = re.compile(
    r"^(?:\d{1,5}(?:-\d{1,5})?)(?:,\d{1,5}(?:-\d{1,5})?)*$"
)


def validate_target(target):
    raw = (target or "").strip()
    if not raw:
        raise ValueError("Enter a private IP address or CIDR network.")

    try:
        network = ipaddress.ip_network(raw, strict=False)
    except ValueError:
        raise ValueError(
            "Enter a valid private IP address or CIDR network."
        ) from None

    if not network.is_private:
        raise ValueError("Only private network targets are allowed.")

    if network.num_addresses > 65536:
        raise ValueError("Network is too large to scan. Use a /16 or smaller.")

    return str(network)


def validate_ports(ports):
    raw = (ports or "").strip()
    if not _PORT_LIST.fullmatch(raw):
        raise ValueError("Ports must look like 22, 80, or 1-1024.")

    for piece in raw.split(","):
        if "-" in piece:
            start, end = (int(part) for part in piece.split("-", 1))
            if start > end:
                raise ValueError(f"Port range {piece} is reversed.")
        else:
            start = end = int(piece)

        if start < 1 or end > 65535:
            raise ValueError("Ports must be between 1 and 65535.")

    return raw


def _host_ip(host):
    addresses = host.findall("address")
    for address in addresses:
        if address.get("addrtype") == "ipv4":
            return address.get("addr")
    for address in addresses:
        if address.get("addrtype") == "ipv6":
            return address.get("addr")
    if addresses:
        return addresses[0].get("addr")
    return None


def scan_network(target, ports="1-1024", detailed=False, timeout=300):
    target = validate_target(target)
    ports = validate_ports(ports)
    timeout = max(30, min(int(timeout), 900))

    # TCP connect scans work without raw-socket privileges.
    command = ["nmap", "-sT", "-T4", "-p", ports, "-oX", "-", target]
    if detailed:
        command = ["nmap", "-sT", "-sV", "-T3", "-p", ports, "-oX", "-", target]

    try:
        result = subprocess.run(
            command,
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )
    except subprocess.TimeoutExpired:
        raise RuntimeError(f"Nmap scan timed out after {timeout} seconds.") from None
    except FileNotFoundError:
        raise RuntimeError(
            "Nmap is not installed. Install nmap, then run the scan again."
        ) from None

    if result.returncode != 0:
        detail = (result.stderr or result.stdout or "Nmap scan failed.").strip()
        raise RuntimeError(detail)

    try:
        root = ET.fromstring(result.stdout)
    except ET.ParseError as exc:
        raise RuntimeError("Nmap did not return a readable scan report.") from exc

    hosts = []
    for host in root.findall("host"):
        ip = _host_ip(host)
        if not ip:
            continue

        status = host.find("status")
        host_data = {
            "ip": ip,
            "status": status.get("state") if status is not None else "unknown",
            "ports": [],
        }

        for port in host.findall(".//port"):
            state = port.find("state")
            service = port.find("service")
            port_id = port.get("portid")
            try:
                port_number = int(port_id)
            except (TypeError, ValueError):
                continue

            host_data["ports"].append({
                "port": port_number,
                "protocol": port.get("protocol") or "unknown",
                "state": state.get("state") if state is not None else "unknown",
                "service": service.get("name") if service is not None else "unknown",
                "version": (service.get("version") or "") if service is not None else "",
            })

        hosts.append(host_data)

    return hosts
