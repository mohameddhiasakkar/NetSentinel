#!/usr/bin/env bash
set -Eeuo pipefail

cd "$(dirname "${BASH_SOURCE[0]}")"

PYTHON_BIN="${PYTHON:-python3}"
if ! command -v "$PYTHON_BIN" >/dev/null 2>&1; then
    echo "Python 3 was not found. Install Python 3.10 or newer, then run this script again."
    exit 1
fi

if [ ! -x ".venv/bin/python" ]; then
    echo "Creating the NetSentinel virtual environment..."
    "$PYTHON_BIN" -m venv .venv
fi

VENV_PYTHON=".venv/bin/python"
MARKER=".venv/.netsentinel_requirements_installed"

if [ ! -f "$MARKER" ] || [ requirements.txt -nt "$MARKER" ]; then
    echo "Installing NetSentinel dependencies (first run or requirements changed)..."
    "$VENV_PYTHON" -m pip install --upgrade pip
    "$VENV_PYTHON" -m pip install -r requirements.txt
    touch "$MARKER"
fi

echo
echo "Starting NetSentinel locally..."
echo "Open http://127.0.0.1:8501 in your browser."
exec "$VENV_PYTHON" -m streamlit run app.py --server.address 127.0.0.1 --server.port 8501
