# 2/3 - Snyk SCA scan (Figures 4.21-4.22)
param(
    [string]$Output = "snyk-report.txt"
)

. "$PSScriptRoot\_scan_common.ps1"
Assert-DevVenv

Write-Host "scan_02 - Snyk (SCA)" -ForegroundColor White
Invoke-SnykScan -Output $Output | Out-Null

Write-Host ""
Write-Host "Next: .\scripts\scan_03_bandit.ps1" -ForegroundColor Gray
Write-Host ""
