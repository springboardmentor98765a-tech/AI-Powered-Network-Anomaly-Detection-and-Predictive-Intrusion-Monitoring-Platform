@echo off
title NetShield AI - Backend (FastAPI)
cd /d "%~dp0backend"
echo Starting NetShield AI Backend Server on http://127.0.0.1:8000 ...
call venv\Scripts\activate.bat
python -m uvicorn app.main:app --reload --host 127.0.0.1 --port 8000
pause
