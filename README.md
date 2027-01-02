# NetSentinel

NetSentinel is a Streamlit-based network monitoring dashboard by Mohamed Dhia Sakkar.

The recommended setup is to run it **locally on your own computer**. Each person runs their own copy, and local SQLite data and generated reports stay in that project folder.

## Quick start

### Linux and macOS

1. Install Python 3.10 or newer.
2. Open a terminal in the downloaded NetSentinel folder.
3. Run:

   ```bash
   chmod +x run.sh
   ./run.sh
   ```

### Windows

1. Install Python 3.10 or newer and enable **Add Python to PATH**.
2. Open the NetSentinel folder in File Explorer.
3. Double-click `run.bat`.

The first launch creates a project-specific `.venv` environment and installs the Python packages. Later launches reuse that environment. The app opens at:

**http://127.0.0.1:8501**

If port 8501 is already in use, stop the other Streamlit process or launch manually with another port:

```bash
.venv/bin/python -m streamlit run app.py --server.address 127.0.0.1 --server.port 8502
```

On Windows, use `.venv\\Scripts\\python.exe` instead of `.venv/bin/python`.

## Manual setup

```bash
python -m venv .venv
source .venv/bin/activate        # Windows: .venv\\Scripts\\activate
python -m pip install --upgrade pip
python -m pip install -r requirements.txt
python -m streamlit run app.py --server.address 127.0.0.1 --server.port 8501
```

## First-time walkthrough

1. Choose **Start here**.
2. Select **Load sample workspace** to explore the dashboard without live capture.
3. Visit **Dashboard**, **Traffic analysis**, and **Threat detection**.
4. Open **Reports** to generate and download a JSON report.

Sample data is illustrative and does not represent a real network.

## Local data and privacy

- The launcher binds to `127.0.0.1`, so the app is reachable from the same computer only.
- SQLite data is stored in `database/netsentinel.db`.
- Generated JSON reports are stored in `reports/`.
- Each local installation has its own database and reports. Running the app on a hosted service stores data on that service instead, not on visitors' computers.
- Do not commit real captures, scan results, credentials, or generated reports to a public repository.
- Back up the database before upgrading or changing the application.

## Optional platform features

Some features depend on operating-system tools, network-interface availability, or additional permissions. The dashboard, sample workspace, analysis, detection, and report workflow can be explored without live packet capture. Do not run the entire application as root just to enable an optional feature.

If a feature is unavailable, the app should display an explanation; use the sample workspace to continue exploring.

## Project structure

```text
NetSentinel/
├── app.py
├── run.sh
├── run.bat
├── database/
│   └── storage.py
├── modules/
│   ├── scanner.py
│   ├── packet_capture.py
│   ├── traffic_analyzer.py
│   ├── detection_engine.py
│   └── report_generator.py
├── reports/
└── requirements.txt
```

## Reliability notes

Database writes use parameterized SQL and explicit transaction cleanup. Detection alerts are saved as a batch. Report exports are validated and written atomically to avoid leaving a partially written final report.

## Author

**Mohamed Dhia Sakkar** — Software Engineer interested in Cybersecurity, Artificial Intelligence, Networking, and Cloud Computing.

- **Portfolio:** [mohamed-dhia-sakkar-portfolio.onrender.com](https://mohamed-dhia-sakkar-portfolio.onrender.com/#home)
- **GitHub:** [mohameddhiasakkar](https://github.com/mohameddhiasakkar)
