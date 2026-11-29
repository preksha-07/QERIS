@echo off
echo Starting QERIS Gateway Backend and UI Dashboard...
start "QERIS Gateway Backend (Port 8000)" cmd /k "%~dp0start_gateway.bat"
timeout /t 2 /nobreak >nul
start "QERIS UI Dashboard (Port 5173)" cmd /k "%~dp0start_ui.bat"
echo.
echo QERIS services initiated:
echo - Backend Gateway: http://localhost:8000
echo - UI Dashboard:    http://localhost:5173
echo.
timeout /t 2 /nobreak >nul
start http://localhost:5173
