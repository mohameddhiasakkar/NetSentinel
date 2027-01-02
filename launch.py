"""Start the local Streamlit app and its loopback-only agent together.

The launcher checks the dashboard port before starting the agent so a failed
second launch cannot leave an unnecessary background agent behind.
"""
from __future__ import annotations

import socket
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent
AGENT_HOST = "127.0.0.1"
AGENT_PORT = 8765
APP_HOST = "127.0.0.1"
APP_PORT = 8501
APP_URL = f"http://{APP_HOST}:{APP_PORT}"


def port_is_open(host: str, port: int, timeout: float = 0.4) -> bool:
    """Return whether a TCP service is already listening at host:port."""
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return True
    except OSError:
        return False


def wait_for_agent(process: subprocess.Popen, timeout: float = 5.0) -> bool:
    """Wait briefly for the agent socket, without assuming startup succeeded."""
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if process.poll() is not None:
            return False
        if port_is_open(AGENT_HOST, AGENT_PORT):
            return True
        time.sleep(0.1)
    return False


def main() -> int:
    # Check first: do not start another agent if the dashboard is already up.
    if port_is_open(APP_HOST, APP_PORT):
        print(f"NetSentinel already appears to be running at {APP_URL}")
        print("Open that address, or stop the existing Streamlit process before restarting.")
        return 0

    python = sys.executable
    agent_process = None

    if not port_is_open(AGENT_HOST, AGENT_PORT):
        print("Starting the read-only NetSentinel local agent...")
        agent_process = subprocess.Popen(
            [python, str(ROOT / "agent" / "netsentinel_agent.py")],
            cwd=ROOT,
        )
        if not wait_for_agent(agent_process):
            print("The local agent did not become ready on 127.0.0.1:8765.")
            if agent_process.poll() is None:
                agent_process.terminate()
                try:
                    agent_process.wait(timeout=3)
                except subprocess.TimeoutExpired:
                    agent_process.kill()
                    agent_process.wait()
            return 1
    else:
        print("A local agent is already listening on 127.0.0.1:8765.")

    print(f"Starting NetSentinel. Open {APP_URL}")
    print("Press Ctrl+C to stop the dashboard and the agent started by this launcher.")

    try:
        result = subprocess.run(
            [
                python, "-m", "streamlit", "run", str(ROOT / "app.py"),
                "--server.address", APP_HOST,
                "--server.port", str(APP_PORT),
            ],
            cwd=ROOT,
            check=False,
        )
        return int(result.returncode)
    except KeyboardInterrupt:
        return 0
    finally:
        if agent_process is not None and agent_process.poll() is None:
            agent_process.terminate()
            try:
                agent_process.wait(timeout=4)
            except subprocess.TimeoutExpired:
                agent_process.kill()
                agent_process.wait()


if __name__ == "__main__":
    raise SystemExit(main())
