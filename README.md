# NetSentinel

NetSentinel is a Streamlit-based network monitoring dashboard by Mohamed Dhia Sakkar.

## Run locally

Requirements:
- Python 3.10 or newer
- The Python dependencies in `requirements.txt`
- The external tools and permissions required by optional platform-specific features

Create an isolated environment and install dependencies:

```bash
python -m venv .venv
source .venv/bin/activate
python -m pip install --upgrade pip
pip install -r requirements.txt
streamlit run app.py
```

Streamlit prints the local URL after startup (normally http://localhost:8501).

## Application data

- SQLite data is stored in `database/netsentinel.db`.
- Generated JSON reports are stored in `reports/`.
- These files contain locally collected application data. Treat them as sensitive and do not commit real captures, scan results, or reports to a public repository.
- Back up the database before upgrading or changing the application.

## Permissions and optional system dependencies

Some platform features may require additional system packages or privileges. If an optional feature is unavailable, use the application's sample session to explore the dashboard without requiring live system access. Do not run the entire web application as root merely to make an optional feature work.

## Project structure

```text
NetSentinel/
├── app.py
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

Database writes use parameterized SQL and explicit transaction cleanup. Report exports are validated and written atomically so an interrupted write does not leave a partially written final report.
