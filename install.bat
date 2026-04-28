@echo off
setlocal
echo.
echo  ============================================
echo   ARGUS v5.0.0 - Open Source Security Platform
echo   Copyright (c) 2026 Octarinox
echo  ============================================
echo.

:: Check Python
python --version >nul 2>&1
if errorlevel 1 (
    echo [ERROR] Python not found. Install from https://python.org
    pause & exit /b 1
)

:: Check Node.js
node --version >nul 2>&1
if errorlevel 1 (
    echo [ERROR] Node.js not found. Install from https://nodejs.org
    pause & exit /b 1
)

:: Check Rust
cargo --version >nul 2>&1
if errorlevel 1 (
    echo [ERROR] Rust not found. Install from https://rustup.rs
    pause & exit /b 1
)

:: Install CLI
echo [1/3] Installing Argus CLI...
cd argus
pip install -e . --quiet
if errorlevel 1 ( echo [ERROR] CLI install failed & pause & exit /b 1 )
echo     - CLI installed
argus --version
cd ..

:: Install GUI deps
echo [2/3] Installing GUI dependencies...
cd argus-gui
call npm install --silent
if errorlevel 1 ( echo [ERROR] npm install failed & pause & exit /b 1 )
echo     - GUI dependencies installed

:: Launch
echo [3/3] Launching Argus GUI...
echo.
echo  Next time just run:
echo    cd argus-gui
echo    npm run tauri dev
echo.
call npm run tauri dev
