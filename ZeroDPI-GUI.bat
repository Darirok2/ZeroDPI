@echo off
chcp 65001 > nul
cd /d "%~dp0"

set "GUI_EXE=zerodpi-gui.exe"
if not exist "%GUI_EXE%" (
    set "GUI_EXE=target\release\zerodpi-gui.exe"
)
if not exist "%GUI_EXE%" (
    set "GUI_EXE=target\debug\zerodpi-gui.exe"
)

if not exist "%GUI_EXE%" (
    echo [ZeroDPI-GUI] Binary not found. Build first: cargo build --release --workspace --offline
    pause
    exit /b 1
)

"%GUI_EXE%" %*
set "EC=%errorlevel%"
if not "%EC%"=="0" pause
exit /b %EC%
