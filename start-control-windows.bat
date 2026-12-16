@echo off
setlocal
cd /d "%~dp0"
where cargo >nul 2>nul
if errorlevel 1 (
    echo [ERROR] Rust / Cargo not found. Install from https://rustup.rs/
    pause
    exit /b 1
)
echo [RUSTMP] Building local server and RustMP Control...
cargo build --locked -p rustmp-server -p rustmp-control
if errorlevel 1 (
    echo [ERROR] Build failed. See messages above.
    pause
    exit /b 1
)
echo [RUSTMP] Opening local control panel...
target\debug\rustmp-control.exe
if errorlevel 1 (
    echo [ERROR] Control panel exited with an error.
    pause
    exit /b 1
)
endlocal
