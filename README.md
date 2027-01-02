# NetSentinel

NetSentinel is a Streamlit-based network visibility dashboard.

## Quick start

### Linux and macOS

1. Install Python 3.10 or newer.
2. Open a terminal in the NetSentinel folder.
3. Run:

   ```bash
   chmod +x run.sh
   ./run.sh
   ```

### Windows

1. Install Python 3.10 or newer and enable **Add Python to PATH**.
2. Double-click `run.bat`.

The app opens at **http://127.0.0.1:8501**.

## Optional: connect your own computer to the hosted website

The hosted Streamlit app runs on a remote server and cannot inspect a visitor's computer. To show your own computer details in **This computer**, run the local agent on the same computer as your browser.

1. Install Python 3.10 or newer.
2. Download or clone this repository.
3. In the project folder, run:

   **Linux / macOS**
   ```bash
   python3 agent/netsentinel_agent.py
   ```

   **Windows**
   ```powershell
   py agent\\netsentinel_agent.py
   ```

4. Keep the terminal open, open NetSentinel, choose **This computer**, and click **Connect / Refresh**.

The agent listens only on `127.0.0.1:8765`. It does not listen on your LAN or the public internet. Browser requests are accepted only from the configured website origins. The default allowlist includes the current NetSentinel Render URL and local development origins.

For a different deployment URL, set `NETSENTINEL_ALLOWED_ORIGINS` to a comma-separated list of exact origins before starting the agent.

Linux/macOS:

```bash
NETSENTINEL_ALLOWED_ORIGINS="https://your-deployment.example" python3 agent/netsentinel_agent.py
```

PowerShell:

```powershell
$env:NETSENTINEL_ALLOWED_ORIGINS="https://your-deployment.example"
py agent\\netsentinel_agent.py
```

### What the agent reports

- Computer name, operating system and version.
- CPU model, architecture and logical core count.
- Total and available RAM.
- Total and free space on the system drive.
- Network adapter names only.

### What it deliberately does not collect

- Local or public IP addresses, MAC addresses, Wi-Fi/SSID names or passwords.
- Other devices, hostnames or services on your network.
- Files, browser history, running processes, packet contents or credentials.
- It does not execute commands sent by the website.

The endpoint is read-only and returns a fixed JSON schema. The browser fetches data from the local agent and renders it in the page; this integration does not upload it to the NetSentinel server. Stop the agent with **Ctrl+C** when finished.

## Data and privacy

- Local SQLite data is stored in `database/netsentinel.db`.
- Generated reports are stored in `reports/`.
- Do not commit real captures, scan results, credentials, or generated reports to a public repository.
- The local agent is optional and is not required for the rest of the dashboard.

## Project structure

```text
NetSentinel/
├── agent/
│   └── netsentinel_agent.py
├── app.py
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
