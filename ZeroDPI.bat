@echo off
chcp 65001 > nul
cd /d "%~dp0"

set "EXE=zerodpi.exe"
if not exist "%EXE%" (
    set "EXE=target\release\zerodpi.exe"
)
if not exist "%EXE%" (
    set "EXE=target\debug\zerodpi.exe"
)

if not exist "%EXE%" (
    echo [ZeroDPI] Binary not found. Build first: cargo build --release --workspace --offline
    pause
    exit /b 1
)

if "%~1"=="" (
    "%EXE%"
    set "EC=%errorlevel%"
    if not "%EC%"=="0" pause
    exit /b %EC%
)

"%EXE%" %*
exit /b %errorlevel%
