# NetSentinel

NetSentinel is a Streamlit-based, local-first system and network visibility dashboard. This README describes the project, its platform prerequisites, repository inspection commands, and privacy boundaries.

> **Scope note:** This guide covers repository setup and code review only. It does not provide commands for running network scans, capturing traffic, or activating threat-detection workflows. Use security functionality only in environments you own or are explicitly authorized to assess.

## Supported platforms

- Windows 10/11 (PowerShell)
- Linux distributions, including Arch Linux (Bash)
- Python 3.10 or newer

## Get the source code

Install Git using the official installer or your distribution's trusted package manager.

### Windows — PowerShell

```powershell
git --version
git clone https://github.com/mohameddhiasakkar/NetSentinel.git
Set-Location NetSentinel
Get-ChildItem
```

### Linux — Bash

```bash
git --version
git clone https://github.com/mohameddhiasakkar/NetSentinel.git
cd NetSentinel
ls -la
```

To inspect the current branch and working-tree state:

**PowerShell and Bash**
```text
git status
git branch --show-current
git log -5 --oneline
```

## Check your Python installation

These commands only print the installed Python version; they do not start NetSentinel.

### Windows — PowerShell

```powershell
py --version
python --version
```

### Linux — Bash

```bash
python --version
python3 --version
```

Use Python 3.10 or newer for compatibility with the project dependencies. If the command is not found, install Python from https://www.python.org/downloads/ or your distribution's official repositories, then open a new terminal.

## Platform notes

### Windows

- Use PowerShell or Windows Terminal.
- During Python installation, enable **Add Python to PATH**.
- The Python Launcher command is usually `py`.
- If `git` or `py` is not recognized, confirm the application is installed and reopen the terminal.

### Linux / Arch Linux

- Use your distribution's trusted package manager for Git and Python.
- The Python executable is commonly `python` or `python3`.
- If a command is not found after installation, reopen the terminal and check your shell's PATH.
- Avoid running development tools as root unless the tool's official documentation specifically requires it.

## Optional desktop utility detection

The **This computer** page can display whether these command-line utilities are present and show version information:

- **Nmap**
- **Wireshark**
- **TShark**

NetSentinel does not silently install these utilities. Refer to their official documentation:

- Nmap: https://nmap.org/download.html
- Wireshark: https://www.wireshark.org/download.html

Detection of an installed executable is not evidence that a scan or packet capture is running.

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

## Local agent data and privacy

The local agent is designed to bind to loopback (`127.0.0.1`) and return a fixed, read-only system-information response. Its reported fields include:

- Computer name, operating system and version.
- CPU model, architecture and logical core count.
- Total and available RAM.
- Total and free space on the system drive.
- Network adapter names.
- Availability and version information for supported desktop utilities.

The current agent does **not** collect Wi-Fi passwords, other users' credentials, files, browser history, or packet contents. It does not accept arbitrary commands from the website.

A hosted website runs remotely and cannot directly inspect a visitor's computer. Local system information is available only through the local agent on that same computer.

## Data storage

- Local SQLite data: `database/netsentinel.db`
- Generated reports: `reports/`

Do not commit real captures, scan results, credentials, personal data, or generated reports to a public repository. Review changes before pushing:

```text
git status
git diff --stat
git diff
```

## Troubleshooting

| Symptom | What to check |
|---|---|
| `git` is not recognized | Install Git and reopen the terminal. |
| `python` is not recognized on Windows | Check the Python PATH option; try the Python Launcher version check above. |
| `python3` is not recognized on Linux | Confirm Python is installed through your distribution's package manager. |
| Wrong Python version | Check both `python --version` and `python3 --version`; select Python 3.10 or newer for the project environment. |
| Utility is shown as unavailable | Confirm it is installed and its executable is discoverable in PATH. |
| Hosted page cannot see local system details | A remote server cannot inspect the client computer; review the documented local-agent privacy model. |

## Author

**Mohamed Dhia Sakkar** — Software Engineer interested in Cybersecurity, Artificial Intelligence, Networking, and Cloud Computing.

- **Portfolio:** [mohamed-dhia-sakkar-portfolio.onrender.com](https://mohamed-dhia-sakkar-portfolio.onrender.com/#home)
- **GitHub:** [mohameddhiasakkar](https://github.com/mohameddhiasakkar)
