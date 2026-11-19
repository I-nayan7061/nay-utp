@echo off
setlocal
title NAY UTP Localhost Server
echo ========================================================
echo   Starting NAY UTP Platform on Localhost...
echo ========================================================

where node >nul 2>nul
if %ERRORLEVEL% neq 0 (
    echo [ERROR] Node.js was not found on PATH.
    echo Node.js 18+ is required to run the NAY UTP server and SQLite engine.
    echo Please download and install Node.js from https://nodejs.org/
    pause
    exit /b 1
)

echo [INFO] Node.js detected.
echo [INFO] URL: http://localhost:3000
echo [INFO] Opening default browser once server is ready...

:: Open browser after 1.5-second delay so server has bound to port 3000
start "" cmd /c "timeout /t 2 /nobreak >nul & start http://localhost:3000"

:: Start Node.js backend server
node server.js
