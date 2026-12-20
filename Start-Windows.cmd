@echo off
cd /d "%~dp0"
if not exist ".venv\Scripts\python.exe" (
  where py >nul 2>nul
  if errorlevel 1 (python -m venv .venv) else (py -3 -m venv .venv)
  if errorlevel 1 goto error
)
fc /b requirements.txt .venv\mnemorvus-requirements >nul 2>nul
if errorlevel 1 (
  .venv\Scripts\python.exe -m pip install -r requirements.txt
  if errorlevel 1 goto error
  copy /y requirements.txt .venv\mnemorvus-requirements >nul
)
echo Open http://127.0.0.1:8501 in your browser. Press Ctrl+C to stop.
.venv\Scripts\python.exe server.py
if errorlevel 1 goto error
exit /b 0
:error
echo Check Python 3.10 or later, your network, and the error above.
pause
