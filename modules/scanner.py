
import subprocess
import ipaddress
import xml.etree.ElementTree as ET


def validate_target(target):
    try:
        network = ipaddress.ip_network(target, strict=False)

        if not network.is_private:
            raise ValueError("Only private network targets are allowed.")

        if network.num_addresses > 65536:
            raise ValueError("Network is too large to scan.")

        return str(network)

    except ValueError:
        raise ValueError(
            "Enter a valid private IP address or CIDR network."
        )


def scan_network(target, ports="1-1024"):
    target = validate_target(target)

    try:
        result = subprocess.run(
            [
                "nmap",
                "-sV",
                "-T3",
                "-p", ports,
                "-oX", "-",
                target
            ],
            capture_output=True,
            text=True,
            timeout=300,
            check=False
        )

        if result.returncode != 0:
            raise RuntimeError(result.stderr or "Nmap scan failed.")

        root = ET.fromstring(result.stdout)
        hosts = []

        for host in root.findall("host"):
            address = host.find("address")
            if address is None:
                continue

            host_data = {
                "ip": address.get("addr"),
                "status": (
                    host.find("status").get("state")
                    if host.find("status") is not None
                    else "unknown"
                ),
                "ports": []
            }

            for port in host.findall(".//port"):
                state = port.find("state")
                service = port.find("service")

                host_data["ports"].append({
                    "port": int(port.get("portid")),
                    "protocol": port.get("protocol"),
                    "state": state.get("state") if state is not None else "unknown",
                    "service": service.get("name") if service is not None else "unknown",
                    "version": service.get("version", "") if service is not None else ""
                })

            hosts.append(host_data)

        return hosts

    except subprocess.TimeoutExpired:
        raise RuntimeError("Nmap scan timed out.")

    except FileNotFoundError:
        raise RuntimeError("Nmap is not installed.")
