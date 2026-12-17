@echo off
REM Starts the preventive SOC demo. Open http://127.0.0.1:8787/demo when it says it is running.
REM Optional: set NVIDIA_API_KEY (or ANTHROPIC_API_KEY) in this window first to turn on model reasoning for every agent.
REM Add  --fresh  to start from a clean state (deletes backend\data).
setlocal
set PY=%USERPROFILE%\py312\python.exe
if not exist "%PY%" set PY=python
cd /d "%~dp0backend"
if /i "%1"=="--fresh" if exist data rmdir /s /q data
"%PY%" run.py
