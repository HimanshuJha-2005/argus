$ErrorActionPreference = "Stop"

$Root = Split-Path -Parent $PSScriptRoot
$Py = Join-Path $Root "argus-python\.venv\Scripts\python.exe"

Write-Host "Starting Argus Local Collector on http://127.0.0.1:4319 ..." -ForegroundColor Cyan
Start-Process -FilePath $Py -ArgumentList "-m uvicorn argus_python.collector:app --host 127.0.0.1 --port 4319" -WorkingDirectory (Join-Path $Root "argus-python")

Write-Host "Starting Sample FastAPI Service on http://127.0.0.1:8000 ..." -ForegroundColor Cyan
Start-Process -FilePath $Py -ArgumentList "-m uvicorn examples.sample_fastapi:app --host 127.0.0.1 --port 8000" -WorkingDirectory (Join-Path $Root "argus-python")

Write-Host "Starting Argus UI Dashboard on http://127.0.0.1:4000 ..." -ForegroundColor Cyan
Start-Process -FilePath "npm.cmd" -ArgumentList "--prefix `"$Root\argus-ui`" run dev" -WorkingDirectory $Root

Write-Host ""
Write-Host "All 3 Argus services launched!" -ForegroundColor Green
Write-Host "1. Open Dashboard: http://localhost:4000"
Write-Host "2. Generate live traffic (run in PowerShell):"
Write-Host "   curl.exe http://127.0.0.1:8000/api/v1/orders/ord_998124"
Write-Host "   curl.exe http://127.0.0.1:8000/api/v1/internal/dump"
Write-Host "   curl.exe -X POST http://127.0.0.1:8000/api/v1/users/usr_456 -H `"Content-Type: application/json`" -d `"{```"name```":```"Vansh```",```"role```":```"LEAD```"}`""
