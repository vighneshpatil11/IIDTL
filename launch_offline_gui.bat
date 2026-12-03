@echo off
title DocFortress - Air-Gapped Offline Document Security
cd /d "%~dp0"

echo =======================================================
echo   DocFortress Air-Gapped Cryptographic Security (Offline)
echo =======================================================
echo Launching Desktop GUI...
echo.

python run_offline_gui.py

if %ERRORLEVEL% NEQ 0 (
    echo.
    echo [!] Application exited with code %ERRORLEVEL%.
    pause
)
