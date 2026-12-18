@echo off
setlocal EnableExtensions
title PromptFirewall - Local Server
cd /d "%~dp0"

rem If this file sits one folder above the project, step into it.
if not exist "app\main.py" if exist "PromptFirewall\app\main.py" cd PromptFirewall
if not exist "app\main.py" (
  echo.
  echo  [X] PromptFirewall files not found here.
  echo      Put this file inside the PromptFirewall folder ^(the one with app\main.py^)
  echo      and double-click it again.
  echo.
  pause
  exit /b 1
)

set "PY=.venv\Scripts\python.exe"

rem --- Create the virtual environment on first run ---------------------------
if not exist "%PY%" (
  echo [1/4] First run in this folder: creating .venv ...
  py -3.12 -m venv .venv 2>nul || py -m venv .venv 2>nul || python -m venv .venv 2>nul
)
if not exist "%PY%" (
  echo.
  echo  [X] Python was not found on this laptop.
  echo      Install Python 3.12 from python.org and tick "Add python.exe to PATH",
  echo      then double-click this file again.
  echo.
  pause
  exit /b 1
)

rem --- Install dependencies only when they are missing ------------------------
"%PY%" -c "import fastapi, uvicorn, pydantic" 2>nul
if errorlevel 1 (
  echo [2/4] Installing dependencies ^(first run only, about a minute^) ...
  "%PY%" -m pip install -r requirements.txt
  if errorlevel 1 (
    echo.
    echo  [X] Install failed. Check the internet connection and run this file again.
    echo.
    pause
    exit /b 1
  )
) else (
  echo [2/4] Dependencies OK - install skipped.
)

rem --- Seed demo data only when the database is brand new ----------------------
if not exist "data\promptfirewall.sqlite3" if exist "scripts\seed_demo.py" (
  echo [3/4] Loading demo data so the dashboard opens with real numbers ...
  "%PY%" scripts\seed_demo.py
) else (
  echo [3/4] Existing data found - demo seed skipped.
)

rem --- Start the server ---------------------------------------------------------
echo [4/4] Starting PromptFirewall ...
echo.
echo  ============================================================
echo   Dashboard : http://127.0.0.1:8000
echo   Browser will open by itself in a few seconds.
echo   Keep THIS window open while using the app.
echo   Press Ctrl+C in this window to stop the server.
echo  ============================================================
echo.
start /min powershell -NoProfile -Command "Start-Sleep -Seconds 3; Start-Process 'http://127.0.0.1:8000'"
"%PY%" -m app.main

echo.
echo  Server stopped. If you saw an error above, copy the full text
echo  and send it to RISHI. Common fix: if port 8000 is busy, close
echo  the other PromptFirewall window first.
echo.
pause
endlocal
