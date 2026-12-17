@echo off
echo Starting VulnTrack SaaS FastAPI Backend on port 8000...
cd /d "%~dp0backend"
if not exist ".venv\Scripts\activate.bat" (
    python -m venv .venv
)
call ".venv\Scripts\activate.bat"
pip install -r requirements.txt
uvicorn app.main:app --host 0.0.0.0 --port 8000 --reload
