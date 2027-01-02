@echo off
setlocal
cd /d "%~dp0"

where py >nul 2>nul
if %errorlevel%==0 (
    set "PYTHON_CMD=py -3"
) else (
    set "PYTHON_CMD=python"
)

%PYTHON_CMD% -c "import sys; raise SystemExit(0 if sys.version_info >= (3, 10) else 1)"
if errorlevel 1 (
    echo NetSentinel requires Python 3.10 or newer.
    goto :failed
)

if not exist ".venv\Scripts\python.exe" (
    echo Creating the NetSentinel virtual environment...
    %PYTHON_CMD% -m venv .venv
    if errorlevel 1 goto :failed
)

if not exist ".venv\.netsentinel_requirements_installed" (
    echo Installing NetSentinel Python dependencies...
    ".venv\Scripts\python.exe" -m pip install --upgrade pip
    if errorlevel 1 goto :failed
    ".venv\Scripts\python.exe" -m pip install -r requirements.txt
    if errorlevel 1 goto :failed
    type nul > ".venv\.netsentinel_requirements_installed"
)

echo.
".venv\Scripts\python.exe" launch.py
if errorlevel 1 goto :failed
goto :eof

:failed
echo.
echo NetSentinel could not start. Read the error above.
pause
exit /b 1
