"""Start the local Streamlit app and its loopback-only agent together.

This launcher is used only by the local run scripts. It never starts on hosted
platforms unless an operator explicitly runs this file there.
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
APP_URL = "http://127.0.0.1:8501"


def agent_is_running() -> bool:
    try:
        with socket.create_connection((AGENT_HOST, AGENT_PORT), timeout=0.5):
            return True
    except OSError:
        return False


def main() -> int:
    python = sys.executable
    agent_process = None

    if not agent_is_running():
        print("Starting the read-only NetSentinel local agent...")
        agent_process = subprocess.Popen(
            [python, str(ROOT / "agent" / "netsentinel_agent.py")],
            cwd=ROOT,
        )
        time.sleep(0.6)
        if agent_process.poll() is not None:
            print("The local agent could not start. Check whether port 8765 is already in use.")
            return 1
    else:
        print("A local agent is already listening on 127.0.0.1:8765.")

    print(f"Starting NetSentinel. Open {APP_URL}")
    print("Press Ctrl+C to stop the dashboard and the agent started by this launcher.")

    try:
        result = subprocess.run(
            [
                python, "-m", "streamlit", "run", str(ROOT / "app.py"),
                "--server.address", "127.0.0.1",
                "--server.port", "8501",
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
