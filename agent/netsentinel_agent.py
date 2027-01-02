"""Read-only NetSentinel Local Agent.

Binds to loopback only and exposes a fixed, non-sensitive system-information schema.
No network scanning, address collection, file access, or remote command execution.
"""
from __future__ import annotations

import json
import os
import platform
import shutil
import socket
import subprocess
import sys
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlparse

HOST = "127.0.0.1"
PORT = 8765
DEFAULT_ORIGINS = {
    "https://netsentinel-aay9.onrender.com",
    "http://localhost:8501",
    "http://127.0.0.1:8501",
}


def _allowed_origins() -> set[str]:
    configured = os.environ.get("NETSENTINEL_ALLOWED_ORIGINS", "")
    if not configured.strip():
        return DEFAULT_ORIGINS
    return {item.strip().rstrip("/") for item in configured.split(",") if item.strip()}


def _read_command(args: list[str], timeout: float = 2.0) -> str | None:
    """Read one value from a standard OS utility; never execute shell input."""
    try:
        result = subprocess.run(
            args, capture_output=True, text=True, timeout=timeout, check=False
        )
        if result.returncode == 0:
            value = (result.stdout or "").strip()
            return value[:500] if value else None
    except (OSError, subprocess.TimeoutExpired):
        pass
    return None


def _cpu_model() -> str:
    model = platform.processor().strip()
    if model:
        return model[:160]
    if sys.platform.startswith("linux"):
        try:
            for line in Path("/proc/cpuinfo").read_text(encoding="utf-8", errors="ignore").splitlines():
                if line.lower().startswith(("model name", "hardware")) and ":" in line:
                    return line.split(":", 1)[1].strip()[:160] or "Unavailable"
        except OSError:
            pass
    elif sys.platform == "darwin":
        model = _read_command(["sysctl", "-n", "machdep.cpu.brand_string"])
        if model:
            return model[:160]
    elif sys.platform == "win32":
        model = os.environ.get("PROCESSOR_IDENTIFIER", "").strip()
        if model:
            return model[:160]
    return "Unavailable"


def _memory_bytes() -> tuple[int | None, int | None]:
    if sys.platform.startswith("linux"):
        try:
            values = {}
            for line in Path("/proc/meminfo").read_text(encoding="ascii").splitlines():
                key, value = line.split(":", 1)
                if key in {"MemTotal", "MemAvailable"}:
                    values[key] = int(value.strip().split()[0]) * 1024
            return values.get("MemTotal"), values.get("MemAvailable")
        except (OSError, ValueError, IndexError):
            return None, None
    if sys.platform == "darwin":
        total_text = _read_command(["sysctl", "-n", "hw.memsize"])
        stats = _read_command(["vm_stat"])
        page_size_text = _read_command(["sysctl", "-n", "hw.pagesize"])
        try:
            total = int(total_text) if total_text else None
            page_size = int(page_size_text) if page_size_text else 4096
            pages: dict[str, int] = {}
            if stats:
                for line in stats.splitlines():
                    if ":" not in line:
                        continue
                    key, raw = line.split(":", 1)
                    digits = "".join(char for char in raw if char.isdigit())
                    if digits:
                        pages[key.strip().lower()] = int(digits)
            available_pages = sum(
                pages.get(key, 0)
                for key in (
                    "pages free", "pages inactive", "pages speculative",
                    "pages purgeable",
                )
            )
            available = available_pages * page_size if pages else None
            return total, available
        except (TypeError, ValueError, OverflowError):
            return None, None
    if sys.platform == "win32":
        try:
            import ctypes
            class MEMORYSTATUSEX(ctypes.Structure):
                _fields_ = [
                    ("dwLength", ctypes.c_ulong), ("dwMemoryLoad", ctypes.c_ulong),
                    ("ullTotalPhys", ctypes.c_ulonglong), ("ullAvailPhys", ctypes.c_ulonglong),
                    ("ullTotalPageFile", ctypes.c_ulonglong), ("ullAvailPageFile", ctypes.c_ulonglong),
                    ("ullTotalVirtual", ctypes.c_ulonglong), ("ullAvailVirtual", ctypes.c_ulonglong),
                    ("ullAvailExtendedVirtual", ctypes.c_ulonglong),
                ]
            status = MEMORYSTATUSEX()
            status.dwLength = ctypes.sizeof(MEMORYSTATUSEX)
            if ctypes.windll.kernel32.GlobalMemoryStatusEx(ctypes.byref(status)):
                return int(status.ullTotalPhys), int(status.ullAvailPhys)
        except (AttributeError, OSError):
            pass
    return None, None


def _uptime_seconds() -> int | None:
    """Return system uptime without collecting user activity."""
    if sys.platform.startswith("linux"):
        try:
            return max(0, int(float(Path("/proc/uptime").read_text().split()[0])))
        except (OSError, ValueError, IndexError):
            return None
    if sys.platform == "win32":
        try:
            import ctypes
            return max(0, int(ctypes.windll.kernel32.GetTickCount64() // 1000))
        except (AttributeError, OSError):
            return None
    if sys.platform == "darwin":
        # The agent process monotonic clock is a safe lower-bound fallback.
        return max(0, int(time.monotonic()))
    return None


def _os_pretty_name() -> str:
    """Read the distribution label from the standard Linux release file."""
    if sys.platform.startswith("linux"):
        try:
            for line in Path("/etc/os-release").read_text(encoding="utf-8").splitlines():
                if line.startswith("PRETTY_NAME="):
                    return line.split("=", 1)[1].strip().strip('"')[:160]
        except OSError:
            pass
    return platform.platform()[:160] or "Unknown"


def _human_bytes(value: int | None) -> str:
    if value is None:
        return "Unavailable"
    amount = float(value)
    for unit in ("B", "KB", "MB", "GB", "TB", "PB"):
        if amount < 1024 or unit == "PB":
            return f"{amount:.1f} {unit}"
        amount /= 1024
    return "Unavailable"


def _tool_version(candidates: tuple[str, ...], version_args: tuple[str, ...]) -> dict:
    """Report whether a named desktop utility is installed; never run its functions."""
    executable = next((shutil.which(name) for name in candidates if shutil.which(name)), None)
    if not executable:
        return {"installed": False, "version": "Not installed"}
    try:
        result = subprocess.run(
            [executable, *version_args],
            capture_output=True,
            text=True,
            timeout=3,
            check=False,
        )
        output = (result.stdout or result.stderr).strip().splitlines()
        version = output[0][:120] if output else "Installed; version unavailable"
        return {"installed": True, "version": version}
    except (OSError, subprocess.TimeoutExpired):
        return {"installed": True, "version": "Installed; version check unavailable"}


def _network_info() -> dict:
    """Read this computer's assigned IPv4 address and default gateway."""
    result = {"local_ipv4": "Unavailable", "network_interface": "Unavailable", "default_gateway": "Unavailable"}
    if not sys.platform.startswith("linux"):
        return result
    addresses = _read_command(["ip", "-o", "-4", "addr", "show", "scope", "global"])
    if addresses:
        for line in addresses.splitlines():
            parts = line.split()
            if "inet" not in parts:
                continue
            try:
                interface = parts[1]
                address = parts[parts.index("inet") + 1].split("/", 1)[0]
                if interface != "lo":
                    result["local_ipv4"] = address
                    result["network_interface"] = interface
                    break
            except (ValueError, IndexError):
                continue
    routes = _read_command(["ip", "route", "show", "default"])
    if routes:
        for line in routes.splitlines():
            parts = line.split()
            if len(parts) >= 3 and parts[0] == "default" and parts[1] == "via":
                result["default_gateway"] = parts[2]
                break
    return result


def _wifi_info() -> dict:
    """Read only the currently connected Wi-Fi link; do not scan nearby networks."""
    unavailable = {"wifi_ssid": "Unavailable", "wifi_signal": "Unavailable"}
    if not sys.platform.startswith("linux"):
        return unavailable
    interfaces = _read_command(["iw", "dev"])
    if not interfaces:
        return unavailable
    names = []
    for line in interfaces.splitlines():
        parts = line.strip().split()
        if len(parts) == 2 and parts[0] == "Interface":
            names.append(parts[1])
    for interface in names:
        link = _read_command(["iw", "dev", interface, "link"])
        if not link or "Not connected." in link:
            continue
        ssid = None
        signal = None
        for line in link.splitlines():
            stripped = line.strip()
            if stripped.startswith("SSID:"):
                ssid = stripped.split(":", 1)[1].strip() or "Hidden network"
            elif stripped.startswith("signal:"):
                signal = stripped.split(":", 1)[1].strip()
        if ssid:
            return {
                "wifi_ssid": ssid[:128],
                "wifi_signal": signal[:40] if signal else "Unavailable",
            }
    return {"wifi_ssid": "Disconnected", "wifi_signal": "Unavailable"}


def collect_system_info() -> dict:
    total_memory, available_memory = _memory_bytes()
    wifi = _wifi_info()
    network = _network_info()
    drive = os.environ.get("SystemDrive", "C:\\") if sys.platform == "win32" else "/"
    try:
        disk = shutil.disk_usage(drive)
        disk_total, disk_free = _human_bytes(disk.total), _human_bytes(disk.free)
    except OSError:
        disk_total, disk_free = "Unavailable", "Unavailable"
    try:
        adapters = sorted({name for _, name in socket.if_nameindex() if name})[:20]
    except OSError:
        adapters = []
    memory_used = (
        max(0, total_memory - available_memory)
        if total_memory is not None and available_memory is not None
        else None
    )
    disk_used = (
        max(0, disk.total - disk.free)
        if "disk" in locals()
        else None
    )
    load_average = None
    get_load_average = getattr(os, "getloadavg", None)
    if get_load_average:
        try:
            load_average = [round(float(value), 2) for value in get_load_average()]
        except (OSError, ValueError):
            pass

    tools = {
        "nmap": _tool_version(("nmap",), ("--version",)),
        "wireshark": _tool_version(("wireshark", "Wireshark"), ("--version",)),
        "tshark": _tool_version(("tshark",), ("--version",)),
    }
    return {
        "service": "NetSentinel Local Agent",
        "schema_version": 4,
        "computer_name": socket.gethostname()[:128] or "Unavailable",
        "operating_system": platform.system() or "Unknown",
        "os_version": platform.release() or "Unknown",
        "os_pretty_name": _os_pretty_name(),
        "architecture": platform.machine() or "Unknown",
        "cpu_model": _cpu_model(),
        "cpu_cores": os.cpu_count() or 0,
        "memory_total": _human_bytes(total_memory),
        "memory_available": _human_bytes(available_memory),
        "memory_used": _human_bytes(memory_used),
        "disk_total": disk_total,
        "disk_free": disk_free,
        "disk_used": _human_bytes(disk_used),
        "uptime_seconds": _uptime_seconds(),
        "load_average": load_average,
        "network_adapters": adapters,
        **network,
        **wifi,
        "tools": tools,
    }


class AgentHandler(BaseHTTPRequestHandler):
    server_version = "NetSentinelLocalAgent/1"

    def _origin(self) -> str | None:
        origin = self.headers.get("Origin", "").rstrip("/")
        return origin if origin and origin in _allowed_origins() else None

    def _send(self, status: int, payload: dict, origin: str | None = None) -> None:
        body = json.dumps(payload, ensure_ascii=True).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        if origin:
            self.send_header("Access-Control-Allow-Origin", origin)
            self.send_header("Vary", "Origin")
        self.end_headers()
        self.wfile.write(body)

    def do_OPTIONS(self) -> None:
        origin = self._origin()
        if not origin:
            self._send(403, {"error": "Origin not allowed"})
            return
        self.send_response(204)
        self.send_header("Access-Control-Allow-Origin", origin)
        self.send_header("Access-Control-Allow-Methods", "GET, OPTIONS")
        self.send_header("Access-Control-Allow-Headers", "Content-Type")
        self.send_header("Access-Control-Allow-Private-Network", "true")
        self.send_header("Access-Control-Max-Age", "300")
        self.send_header("Vary", "Origin")
        self.end_headers()

    def do_GET(self) -> None:
        if self.client_address[0] not in {"127.0.0.1", "::1"}:
            self._send(403, {"error": "Loopback clients only"})
            return
        if self.headers.get("Host", "") not in {f"{HOST}:{PORT}", f"localhost:{PORT}"}:
            self._send(403, {"error": "Invalid host"})
            return
        if urlparse(self.path).path != "/api/v1/system":
            self._send(404, {"error": "Not found"})
            return
        origin = self._origin()
        if not origin:
            self._send(403, {"error": "Origin not allowed"})
            return
        self._send(200, collect_system_info(), origin)

    def log_message(self, format: str, *args) -> None:
        return


def main() -> None:
    server = ThreadingHTTPServer((HOST, PORT), AgentHandler)
    print(f"NetSentinel Local Agent listening on http://{HOST}:{PORT}")
    print("Read-only local system information endpoint. Press Ctrl+C to stop.")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nStopping NetSentinel Local Agent.")
    finally:
        server.server_close()


if __name__ == "__main__":
    main()
