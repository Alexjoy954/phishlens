# PhishLens Local Launcher (Windows PowerShell)
$ErrorActionPreference = "Stop"

$RootDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$BackendDir = Join-Path $RootDir "backend"
$FrontendDir = Join-Path $RootDir "frontend"
$VenvPython = Join-Path $BackendDir ".venv\Scripts\python.exe"

if (-not (Test-Path $VenvPython)) {
    Write-Error "Virtual environment not found at $VenvPython. Run 'python -m venv backend\.venv' and install requirements first."
}

Write-Host "Starting PhishLens Backend (http://127.0.0.1:8001)..." -ForegroundColor Cyan
$BackendProc = Start-Process -FilePath $VenvPython `
    -ArgumentList "-m", "uvicorn", "app.main:app", "--host", "127.0.0.1", "--port", "8001" `
    -WorkingDirectory $BackendDir `
    -PassThru

Write-Host "Starting PhishLens Frontend (http://localhost:5173)..." -ForegroundColor Cyan
$FrontendProc = Start-Process -FilePath "npm.cmd" `
    -ArgumentList "run", "dev" `
    -WorkingDirectory $FrontendDir `
    -PassThru

Write-Host ""
Write-Host "PhishLens is running!" -ForegroundColor Green
Write-Host "  Frontend UI : http://localhost:5173"
Write-Host "  Backend API : http://127.0.0.1:8001/api/health"
Write-Host ""
Write-Host "Press Enter to stop both servers..."
Read-Host | Out-Null

Stop-Process -Id $BackendProc.Id -ErrorAction SilentlyContinue
Stop-Process -Id $FrontendProc.Id -ErrorAction SilentlyContinue
Write-Host "PhishLens servers stopped."
