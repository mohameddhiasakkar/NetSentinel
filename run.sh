#!/usr/bin/env bash
set -Eeuo pipefail

cd "$(dirname "${BASH_SOURCE[0]}")"

PYTHON_BIN="${PYTHON:-python3}"
if ! command -v "$PYTHON_BIN" >/dev/null 2>&1; then
    echo "Python 3.10 or newer was not found. Install Python, then run this script again."
    exit 1
fi

if ! "$PYTHON_BIN" -c 'import sys; raise SystemExit(0 if sys.version_info >= (3, 10) else 1)'; then
    echo "NetSentinel requires Python 3.10 or newer."
    exit 1
fi

if [ ! -x ".venv/bin/python" ]; then
    echo "Creating the NetSentinel virtual environment..."
    "$PYTHON_BIN" -m venv .venv
fi

VENV_PYTHON=".venv/bin/python"
MARKER=".venv/.netsentinel_requirements_installed"

if [ ! -f "$MARKER" ] || [ requirements.txt -nt "$MARKER" ]; then
    echo "Installing NetSentinel Python dependencies..."
    "$VENV_PYTHON" -m pip install --upgrade pip
    "$VENV_PYTHON" -m pip install -r requirements.txt
    touch "$MARKER"
fi

echo
"$VENV_PYTHON" launch.py
