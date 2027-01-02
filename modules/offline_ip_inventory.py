"""Safe parsers for user-provided, offline network result exports.

This module never starts a scan, opens a network interface, or captures traffic.
"""
import csv
import io
import ipaddress
import xml.etree.ElementTree as ET

MAX_IMPORT_BYTES = 10 * 1024 * 1024


def _check_size(raw: bytes) -> None:
    if not raw:
        raise ValueError("The selected file is empty.")
    if len(raw) > MAX_IMPORT_BYTES:
        raise ValueError("File is larger than the 10 MB import limit.")


def parse_nmap_xml(raw: bytes) -> tuple[list[dict], list[dict]]:
    """Return host inventory and port rows from an existing Nmap XML export."""
    _check_size(raw)
    try:
        root = ET.fromstring(raw)
    except ET.ParseError as exc:
        raise ValueError(f"Invalid Nmap XML: {exc}") from exc

    hosts = []
    ports_out = []
    for host in root.findall(".//host"):
        addresses = host.findall("address")
        ip_addresses = []
        mac = ""
        vendor = ""
        for address in addresses:
            kind = (address.get("addrtype") or "").lower()
            value = (address.get("addr") or "").strip()
            if kind in ("ipv4", "ipv6"):
                try:
                    ip_addresses.append(str(ipaddress.ip_address(value)))
                except ValueError:
                    continue
            elif kind == "mac":
                mac = value
                vendor = address.get("vendor", "")

        if not ip_addresses:
            continue

        hostname = next(
            (item.get("name", "") for item in host.findall("./hostnames/hostname")
             if item.get("name")),
            "",
        )
        status_node = host.find("status")
        status = status_node.get("state", "unknown") if status_node is not None else "unknown"
        host_ports = []
        for port in host.findall("./ports/port"):
            state_node = port.find("state")
            service_node = port.find("service")
            row = {
                "IP": ip_addresses[0],
                "Protocol": port.get("protocol", ""),
                "Port": port.get("portid", ""),
                "State": state_node.get("state", "unknown") if state_node is not None else "unknown",
                "Service": service_node.get("name", "") if service_node is not None else "",
                "Product": service_node.get("product", "") if service_node is not None else "",
                "Version": service_node.get("version", "") if service_node is not None else "",
            }
            host_ports.append(row)
            ports_out.append(row)

        for address in ip_addresses:
            hosts.append({
                "IP address": address,
                "Hostname": hostname,
                "Status": status,
                "MAC address": mac,
                "Vendor": vendor,
                "Source": "Nmap XML import",
                "Open ports": sum(1 for item in host_ports if item["State"] == "open"),
            })

    return hosts, ports_out


def parse_wireshark_csv(raw: bytes) -> list[dict]:
    """Extract IP addresses from an existing Wireshark CSV export."""
    _check_size(raw)
    try:
        text = raw.decode("utf-8-sig")
    except UnicodeDecodeError as exc:
        raise ValueError("Wireshark CSV must be UTF-8 encoded.") from exc

    reader = csv.DictReader(io.StringIO(text))
    if not reader.fieldnames:
        raise ValueError("CSV has no header row.")

    headers = {name.strip().casefold(): name for name in reader.fieldnames if name}
    source_key = next((headers[key] for key in ("source", "src", "address a") if key in headers), None)
    destination_key = next((headers[key] for key in ("destination", "dest", "dst", "address b") if key in headers), None)
    address_key = next((headers[key] for key in ("address", "ip address") if key in headers), None)

    if not (source_key or destination_key or address_key):
        raise ValueError(
            "Could not find IP columns. Export a Wireshark CSV with Source/Destination "
            "or Address columns."
        )

    counts = {}
    for row in reader:
        for key in (source_key, destination_key, address_key):
            if not key:
                continue
            value = (row.get(key) or "").strip()
            try:
                address = str(ipaddress.ip_address(value))
            except ValueError:
                continue
            counts[address] = counts.get(address, 0) + 1

    return [
        {
            "IP address": address,
            "Hostname": "",
            "Status": "Observed in imported CSV",
            "MAC address": "",
            "Vendor": "",
            "Source": "Wireshark CSV import",
            "Open ports": "",
            "Occurrences": count,
        }
        for address, count in sorted(counts.items(), key=lambda item: item[0])
    ]
