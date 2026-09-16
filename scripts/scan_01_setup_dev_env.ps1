# 1/3 - Create .venv and install app + Bandit (run once per machine)
$ErrorActionPreference = "Stop"
$Root = Split-Path -Parent $PSScriptRoot
Set-Location $Root

Write-Host ""
Write-Host "scan_01 - Setup dev environment" -ForegroundColor White
Write-Host "Project: $Root" -ForegroundColor Gray
Write-Host ""

if (-not (Get-Command python -ErrorAction SilentlyContinue)) {
    Write-Host "ERROR: Python not found on PATH. Install Python 3.11+ and reopen the terminal." -ForegroundColor Red
    exit 1
}

$Py = Join-Path $Root ".venv\Scripts\python.exe"
$Pip = Join-Path $Root ".venv\Scripts\pip.exe"

if (-not (Test-Path $Py)) {
    Write-Host "Creating virtual environment at .venv ..." -ForegroundColor Cyan
    python -m venv .venv
    if (-not (Test-Path $Py)) {
        Write-Host "ERROR: Failed to create .venv" -ForegroundColor Red
        exit 1
    }
} else {
    Write-Host ".venv already exists." -ForegroundColor Green
}

Write-Host "Upgrading pip ..." -ForegroundColor Cyan
& $Py -m pip install --upgrade pip -q

Write-Host "Installing requirements.txt ..." -ForegroundColor Cyan
& $Pip install -r requirements.txt -q

Write-Host "Installing requirements-dev.txt (Bandit) ..." -ForegroundColor Cyan
& $Pip install -r requirements-dev.txt -q

Write-Host ""
Write-Host "Verifying Bandit ..." -ForegroundColor Cyan
& $Py -m bandit --version

if (Get-Command snyk -ErrorAction SilentlyContinue) {
    Write-Host ""
    Write-Host "Snyk CLI:" -ForegroundColor Cyan
    snyk --version
} else {
    Write-Host ""
    Write-Host "Snyk: not on PATH (optional). Install with: npm install -g snyk" -ForegroundColor Yellow
}

Write-Host ""
Write-Host "Setup complete." -ForegroundColor Green
Write-Host "  Next: .\scripts\scan_02_snyk.ps1" -ForegroundColor Gray
Write-Host "  Then: .\scripts\scan_03_bandit.ps1" -ForegroundColor Gray
Write-Host ""
