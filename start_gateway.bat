@echo off
echo Starting QERIS Security Gateway Backend...
cd /d "%~dp0"
if exist "..\.venv\Scripts\activate.bat" (
    call "..\.venv\Scripts\activate.bat"
)
if not defined QERIS_ADMIN_API_KEY set "QERIS_ADMIN_API_KEY=qeris-admin-dev-key"
python -m uvicorn qeris.s2.gateway:app --host 0.0.0.0 --port 8000
