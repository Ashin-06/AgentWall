@echo off
SETLOCAL EnableDelayedExpansion
title AgentWall Native Runner

echo ################################################
echo #      AgentWall Native Startup Script          #
echo ################################################
echo.

:: Check for Python
python --version >nul 2>&1
if %ERRORLEVEL% NEQ 0 (
    echo [ERROR] Python is not installed or not in PATH.
    pause
    exit /b
)

:: Check for Virtual Env or Install Deps
if not exist "venv" (
    echo [INFO] Creating virtual environment...
    python -m venv venv
)

echo [1/3] Installing/Updating dependencies...
call venv\Scripts\activate
pip install -q -r requirements.txt

:: Check for .env
if not exist ".env" (
    echo [INFO] Creating .env from .env.example...
    copy .env.example .env
)

echo [2/3] Starting AgentWall Proxy (Native Mode)...
echo [INFO] API will be available at http://localhost:8000
echo.
echo ################################################
echo #  TIP: Run start_dashboard.bat for the full   #
echo #  dashboard experience (backend + React UI)    #
echo ################################################
echo.

set AGENTWALL_ENV=development
set REDIS_URL=
if not defined AGENTWALL_HMAC_KEY (
    if not exist ".agentwall\keys\agentwall.env" set AGENTWALL_DEV_MODE=1
)

python -m uvicorn agentwall.main:app --host 127.0.0.1 --port 8000 --reload --ws websockets

echo.
pause
