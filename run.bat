@echo off
setlocal
cd /d "%~dp0"

where py >nul 2>nul
if %errorlevel%==0 (
    set "PYTHON_CMD=py -3"
) else (
    set "PYTHON_CMD=python"
)

if not exist ".venv\Scripts\python.exe" (
    echo Creating the NetSentinel virtual environment...
    %PYTHON_CMD% -m venv .venv
    if errorlevel 1 goto :failed
)

if not exist ".venv\.netsentinel_requirements_installed" (
    echo Installing NetSentinel dependencies...
    ".venv\Scripts\python.exe" -m pip install --upgrade pip
    if errorlevel 1 goto :failed
    ".venv\Scripts\python.exe" -m pip install -r requirements.txt
    if errorlevel 1 goto :failed
    type nul > ".venv\.netsentinel_requirements_installed"
)

echo.
echo Starting NetSentinel locally...
echo Open http://127.0.0.1:8501 in your browser.
".venv\Scripts\python.exe" -m streamlit run app.py --server.address 127.0.0.1 --server.port 8501
if errorlevel 1 goto :failed
goto :eof

:failed
echo.
echo NetSentinel could not start. Read the error above.
pause
exit /b 1
