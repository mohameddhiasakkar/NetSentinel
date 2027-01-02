# NetSentinel

NetSentinel is a Streamlit-based, local-first system and network visibility dashboard.

## Quick start

### Linux

1. Install Python 3.10 or newer (including the `venv` module).
2. Clone or download this repository.
3. Open a terminal in the project folder and run:

   ```bash
   chmod +x run.sh
   ./run.sh
   ```

### macOS

1. Install Python 3.10 or newer.
2. Open Terminal in the project folder.
3. Run:

   ```bash
   chmod +x run.sh
   ./run.sh
   ```

### Windows

1. Install Python 3.10 or newer and enable **Add Python to PATH** (the Python Launcher is also supported).
2. Double-click `run.bat`.

The first launch creates a virtual environment and installs the Python packages in `requirements.txt`. The launcher then starts the local read-only agent and Streamlit dashboard together. Open **http://127.0.0.1:8501**.

Press **Ctrl+C** in the launcher terminal to stop the dashboard and the agent started by that launcher. If an agent is already listening on port 8765, the launcher reuses it and does not stop that existing process.

## Optional desktop utilities

The **This computer** page automatically checks whether these command-line utilities are installed and displays their version information:

- **Nmap** — installation detection only.
- **Wireshark** — installation detection only.
- **TShark** — installation detection only.

NetSentinel does not install these system utilities silently. Install them yourself from their official project websites or your operating system's trusted package manager, then restart NetSentinel:

- Nmap: https://nmap.org/download.html
- Wireshark: https://www.wireshark.org/download.html

On Linux, package names and permissions vary by distribution. Follow the official documentation for your distribution. Do not run the dashboard as administrator/root merely to make a utility appear as installed.

## Using the hosted website

A hosted Streamlit app runs on a remote server and cannot inspect a visitor's computer. To display your own computer details while using the hosted website, run the local agent on the same computer as your browser:

**Linux / macOS**
```bash
python3 agent/netsentinel_agent.py
```

**Windows**
```powershell
py agent\netsentinel_agent.py
```

Keep the terminal open, then open the hosted website and select **This computer**. The agent listens only on `127.0.0.1:8765`. Browser requests are accepted only from configured website origins. The default allowlist includes the NetSentinel Render URL and local development origins.

For a different deployment URL, set `NETSENTINEL_ALLOWED_ORIGINS` to a comma-separated list of exact origins before starting the agent.

Linux/macOS:
```bash
NETSENTINEL_ALLOWED_ORIGINS="https://your-deployment.example" python3 agent/netsentinel_agent.py
```

PowerShell:
```powershell
$env:NETSENTINEL_ALLOWED_ORIGINS="https://your-deployment.example"
py agent\netsentinel_agent.py
```

## What the local agent reports

- Computer name, operating system and version.
- CPU model, architecture and logical core count.
- Total and available RAM.
- Total and free space on the system drive.
- Network adapter names.
- Whether Nmap, Wireshark and TShark are installed, plus their version strings when available.

The agent binds to loopback only and serves a fixed, read-only JSON response. It does not accept commands from the website.

## Privacy and scope

- The local agent listens only on `127.0.0.1`; it is not exposed to the LAN or public internet.
- The current agent does not collect Wi-Fi passwords, local/public IP addresses, MAC addresses, other LAN devices, files, browser history, running processes, packet contents or credentials.
- Tool detection checks executable availability and version output only. It does not start scans or captures.
- The browser renders the local response; it is not uploaded to the hosted NetSentinel server.
- Local SQLite data and generated reports are stored outside the cloned repository in a per-OS-user NetSentinel data directory: Linux `~/.local/share/netsentinel/`, macOS `~/Library/Application Support/NetSentinel/`, Windows `%LOCALAPPDATA%\\NetSentinel\\` (or the custom `NETSENTINEL_DATA_DIR` location).
- Runtime databases, SQLite journal files, reports, logs and packet captures are excluded by `.gitignore`. Keep real captures, scan results, credentials and generated reports out of Git commits.
- Each operating-system account gets its own local data directory. On Linux and macOS, NetSentinel applies owner-only directory/file permissions where supported. Windows uses the current user's Local AppData directory and its inherited account permissions.
- Existing data in the old `database/netsentinel.db` location is copied to the new per-user location on first database initialization; the original file is left untouched.

## Project structure

```text
NetSentinel/
├── agent/
│   └── netsentinel_agent.py
├── app.py
├── launch.py
├── modules/
│   └── network_overview_demo.py
├── database/
├── requirements.txt
├── run.sh
└── run.bat
```

## Author

**Mohamed Dhia Sakkar** — Software Engineer interested in Cybersecurity, Artificial Intelligence, Networking, and Cloud Computing.

- **Portfolio:** [mohamed-dhia-sakkar-portfolio.onrender.com](https://mohamed-dhia-sakkar-portfolio.onrender.com/#home)
- **GitHub:** [mohameddhiasakkar](https://github.com/mohameddhiasakkar)
