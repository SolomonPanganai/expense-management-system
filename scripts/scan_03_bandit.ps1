# 3/3 - Bandit SAST scan (Figures 4.15-4.16)
param(
  [string]$Output = "bandit-report.txt",

  # Minimum severity to include: all | low | medium | high
  [ValidateSet("all", "low", "medium", "high")]
  [string]$Severity = "all",

  # Minimum confidence to include: all | low | medium | high
  [ValidateSet("all", "low", "medium", "high")]
  [string]$Confidence = "all",

  # Report format: txt (default), json, html, csv, xml, yaml
  [ValidateSet("txt", "json", "html", "csv", "xml", "yaml")]
  [string]$Format = "txt",

  # Shortcuts (override -Severity when set)
  [switch]$HighOnly,      # only HIGH severity
  [switch]$ExcludeLow,    # no LOW (medium + high only)
  [switch]$IncludeLow     # explicit: include LOW and above (same as -Severity low)
)

. "$PSScriptRoot\_scan_common.ps1"
Assert-DevVenv

Write-Host "scan_03 - Bandit (SAST)" -ForegroundColor White
Invoke-BanditScan `
  -BanditOutput $Output `
  -Severity $Severity `
  -Confidence $Confidence `
  -Format $Format `
  -HighOnly:$HighOnly `
  -ExcludeLow:$ExcludeLow `
  -IncludeLow:$IncludeLow

Write-Host ""
