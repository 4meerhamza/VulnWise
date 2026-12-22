@echo off
rem Double-click this file on Windows. The first start installs everything, later starts are fast.
setlocal
cd /d "%~dp0"
if exist ".venv\installed.txt" goto start

set "PY="
where py >nul 2>nul && set "PY=py -3"
if not defined PY where python >nul 2>nul && set "PY=python"
if not defined PY (
    echo Python was not found. Install Python 3.10 or newer from https://www.python.org/downloads/
    echo and tick "Add python.exe to PATH" in the installer. Then start this file again.
    pause
    exit /b 1
)
echo Preparing VulnWise. This happens only once and takes a few minutes.
%PY% -m venv .venv || goto failed
".venv\Scripts\python.exe" -m pip install --upgrade pip --quiet
".venv\Scripts\python.exe" -m pip install -e ".[app]" || goto failed
echo ok> ".venv\installed.txt"

:start
start "" ".venv\Scripts\pythonw.exe" -m vulnwise gui
exit /b 0

:failed
echo.
echo The installation failed. Read the message above, or see "Problems" in README.md.
pause
exit /b 1
