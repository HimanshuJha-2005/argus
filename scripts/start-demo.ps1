$ErrorActionPreference = "Stop"

$Root = Split-Path -Parent $PSScriptRoot
$ArgusExe = Join-Path $Root "argus-python\.venv\Scripts\argus.exe"

Write-Host "Starting Sample FastAPI + Local Collector (127.0.0.1:4319) via argus run ..." -ForegroundColor Cyan
Start-Process -FilePath $ArgusExe -ArgumentList "run --asgi examples.sample_fastapi:app --service orders-python-service --port 8000 --reset" -WorkingDirectory (Join-Path $Root "argus-python")

Write-Host "Starting Argus Landing Page & Quickstart on http://127.0.0.1:4000 ..." -ForegroundColor Cyan
Start-Process -FilePath "npm.cmd" -ArgumentList "--prefix `"$Root\argus-ui`" run dev" -WorkingDirectory $Root

Write-Host ""
Write-Host "Argus local demo launched!" -ForegroundColor Green
Write-Host "1. Send sample traffic (PowerShell):"
Write-Host "   Invoke-RestMethod http://127.0.0.1:8000/api/v1/orders/ord_998124"
Write-Host "   Invoke-RestMethod http://127.0.0.1:8000/api/v1/internal/dump"
Write-Host "2. Inspect & enforce via CLI:"
Write-Host "   `"$ArgusExe`" status --service orders-python-service"
Write-Host "   `"$ArgusExe`" gate --service orders-python-service --min-severity HIGH"
Write-Host "3. Landing page & Quickstart preview: http://127.0.0.1:4000/quickstart"
