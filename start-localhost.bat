@echo off
title NAY UTP Localhost Server
echo ========================================================
echo   Starting NAY UTP Platform on Localhost...
echo ========================================================

where node >nul 2>nul
if %ERRORLEVEL% equ 0 (
    echo [INFO] Found Node.js. Starting custom server...
    start http://localhost:3000
    node server.js
    goto end
)

where python >nul 2>nul
if %ERRORLEVEL% equ 0 (
    echo [INFO] Node.js not found. Falling back to Python server...
    start http://localhost:3000
    python -m http.server 3000 --directory NAY
    goto end
)

echo [ERROR] Neither Node.js nor Python was found on PATH.
echo Please install Node.js or Python to run the localhost server.
pause

:end
