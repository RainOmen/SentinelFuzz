@echo off
setlocal enabledelayedexpansion
title SentinelFuzz Launcher
cd /d "%~dp0code"

echo ======================================================================
echo           SentinelFuzz Windows One-Click Bootstrap Launcher           
echo ======================================================================

set "PY_EXE="
if exist ".venv\Scripts\python.exe" (
    set "PY_EXE=.venv\Scripts\python.exe"
) else (
    where python >nul 2>nul
    if !errorlevel! equ 0 (
        set "PY_EXE=python"
    ) else (
        where py >nul 2>nul
        if !errorlevel! equ 0 (
            set "PY_EXE=py"
        )
    )
)

if "!PY_EXE!"=="" (
    echo [ERROR] No Python interpreter found on this system.
    echo Please install Python 3.10+ from https://www.python.org/ and ensure it is in PATH.
    echo.
    pause
    exit /b 1
)

"!PY_EXE!" launcher.py
if %errorlevel% neq 0 (
    echo.
    echo ======================================================================
    echo [ERROR] SentinelFuzz launcher terminated with error code !errorlevel!.
    echo Review the diagnostic output above.
    echo ======================================================================
    pause
)
