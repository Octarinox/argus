@echo off
setlocal
echo.
echo  ============================================
echo   ARGUS - Build Standalone .exe
echo   Copyright (c) 2026 Octarinox
echo  ============================================
echo.

:: Step 1 - PyInstaller CLI → argus.exe
echo [1/3] Building CLI with PyInstaller...
pip install pyinstaller --quiet
cd argus
pyinstaller --onefile --name argus --icon ../argus-gui/src-tauri/icons/icon.ico ^
    --hidden-import=argus.modules.recon.scanner ^
    --hidden-import=argus.modules.web.scanner ^
    --hidden-import=argus.modules.network.scanner ^
    --hidden-import=argus.modules.ai.tester ^
    --hidden-import=argus.modules.ai.analyzer ^
    --hidden-import=argus.modules.report.generator ^
    --hidden-import=argus.modules.dashboard.store ^
    --hidden-import=argus.modules.plugins.manager ^
    --collect-all=argus ^
    argus/cli.py
if errorlevel 1 ( echo [ERROR] PyInstaller failed & pause & exit /b 1 )
echo     - argus\dist\argus.exe built

:: Step 2 - Copy argus.exe into Tauri bundle
echo [2/3] Copying argus.exe to Tauri sidecar...
if not exist "..\argus-gui\src-tauri\binaries" mkdir "..\argus-gui\src-tauri\binaries"
copy "dist\argus.exe" "..\argus-gui\src-tauri\binaries\argus-x86_64-pc-windows-msvc.exe"
cd ..

:: Step 3 - Build Tauri .exe installer
echo [3/3] Building Tauri installer...
cd argus-gui
call npm install --silent
call npm run tauri build
if errorlevel 1 ( echo [ERROR] Tauri build failed & pause & exit /b 1 )
cd ..

echo.
echo  ============================================
echo   BUILD COMPLETE
echo   Installer: argus-gui\src-tauri\target\release\bundle\
echo  ============================================
pause
