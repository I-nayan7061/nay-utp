# ========================================================
#   NAY UTP Platform - Localhost Launcher (PowerShell)
# ========================================================

Write-Host "========================================================" -ForegroundColor Cyan
Write-Host "  Starting NAY UTP Platform on Localhost...             " -ForegroundColor Cyan
Write-Host "========================================================" -ForegroundColor Cyan

if (-not (Get-Command node -ErrorAction SilentlyContinue)) {
    Write-Host "[ERROR] Node.js was not found on PATH." -ForegroundColor Red
    Write-Host "Node.js 18+ is required to run NAY UTP. Download from https://nodejs.org/" -ForegroundColor Yellow
    exit 1
}

Write-Host "[INFO] Node.js $(node -v) detected." -ForegroundColor Green
Write-Host "[INFO] Server URL: http://localhost:3000" -ForegroundColor Green
Write-Host "[INFO] Opening browser in 2 seconds..." -ForegroundColor Gray

# Open browser asynchronously after 2 seconds
Start-Job -ScriptBlock {
    Start-Sleep -Seconds 2
    Start-Process "http://localhost:3000"
} | Out-Null

# Start server
node server.js
