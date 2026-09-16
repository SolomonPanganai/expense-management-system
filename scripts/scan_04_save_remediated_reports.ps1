# Save post-remediation scan outputs for dissertation Figures 4.16, 4.20, 4.22
$ErrorActionPreference = "Stop"
. "$PSScriptRoot\_scan_common.ps1"
Assert-DevVenv

Write-Host "Re-installing upgraded requirements.txt ..." -ForegroundColor Cyan
& (Join-Path $script:ScanRoot ".venv\Scripts\pip.exe") install -r requirements.txt -q

Write-Host ""
Write-Host "=== Bandit remediated ===" -ForegroundColor Cyan
& $script:ScanPy -m bandit -c bandit.yaml -r app.py init_db.py -f txt -o bandit-remediated.txt -q
Get-Content bandit-remediated.txt -Tail 14

Write-Host ""
Write-Host "=== Snyk remediated ===" -ForegroundColor Cyan
Invoke-SnykScan -Output "snyk-remediated.txt" | Out-Null

Write-Host ""
Write-Host "Reports: bandit-remediated.txt, snyk-remediated.txt" -ForegroundColor Green
Write-Host "ZAP: screenshot saved as docs\images\figure-4-20-zap-remediated.png" -ForegroundColor Green
Write-Host "Embed in Word: .\.venv\Scripts\python.exe docs\embed_scan_screenshots.py" -ForegroundColor Gray
Write-Host ""
