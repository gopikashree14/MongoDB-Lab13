@echo off
REM Starts the ThreatGuard read-only Windows scanner agent on the HOST (not in Docker).
REM No administrator rights needed. Leave this window open while using the chatbot.
cd /d "%~dp0"
if not exist .venv-agent (
    echo Creating virtual environment...
    py -3 -m venv .venv-agent || python -m venv .venv-agent
    call .venv-agent\Scripts\activate.bat
    pip install -r requirements-agent.txt
) else (
    call .venv-agent\Scripts\activate.bat
)
python windows_agent.py
pause
