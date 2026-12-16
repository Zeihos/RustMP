@echo off
setlocal
cd /d "%~dp0"
echo [RUSTMP] Starting portable control panel on http://127.0.0.1:8787
rustmp-control.exe
if errorlevel 1 (
    echo [ERROR] Could not start RustMP Control.
    pause
    exit /b 1
)
endlocal
