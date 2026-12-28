@echo off
rem NetShield AI - first-time setup on Windows
cd /d "%~dp0"
where py >nul 2>nul || (echo Install Python 3.12 from https://www.python.org/downloads/ first. & goto fail)
where npm >nul 2>nul || (echo Install Node.js LTS from https://nodejs.org first. & goto fail)

cd backend
if not exist .venv py -3.12 -m venv .venv
if not exist .venv\Scripts\python.exe (echo Python 3.12 was not found. & goto fail)
.venv\Scripts\python -m pip install -r requirements.txt || goto fail
if not exist .env copy .env.example .env >nul
echo.
echo Create the first administrator. If one already exists, a message is shown and setup continues.
set /p ADMIN_EMAIL=Administrator email: 
.venv\Scripts\python -m app.create_admin --username admin --email "%ADMIN_EMAIL%"

cd ..\frontend
call npm install || goto fail
if not exist .env.local echo NEXT_PUBLIC_API_URL=http://localhost:8000> .env.local
echo.
echo Setup finished. Now double-click start-windows.bat
pause
exit /b 0

:fail
echo Setup stopped. Fix the problem above and run this file again.
pause
exit /b 1
