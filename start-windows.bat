@echo off
rem NetShield AI - start the backend and the frontend in two windows
cd /d "%~dp0"
if not exist backend\.venv\Scripts\python.exe (echo Run setup-windows.bat first. & pause & exit /b 1)
start "NetShield backend" /d "%~dp0backend" cmd /k ".venv\Scripts\python -m uvicorn app.main:app --host 127.0.0.1 --port 8000"
start "NetShield frontend" /d "%~dp0frontend" cmd /k "npm run dev"
timeout /t 12 /nobreak >nul
start http://localhost:3000
