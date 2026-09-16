# Shared helpers for scan_*.ps1 (do not run directly)
$script:ScanRoot = Split-Path -Parent $PSScriptRoot
$script:ScanPy = Join-Path $ScanRoot ".venv\Scripts\python.exe"

function Assert-DevVenv {
    if (-not (Test-Path $script:ScanPy)) {
        Write-Host "ERROR: .venv not found. Run first:" -ForegroundColor Red
        Write-Host "  .\scripts\scan_01_setup_dev_env.ps1" -ForegroundColor Yellow
        exit 1
    }
    Set-Location $script:ScanRoot
}

function Invoke-ExternalCommand {
    param(
        [Parameter(Mandatory = $true)]
        [scriptblock]$Command,
        [string]$ReportFile
    )
    $savedEap = $ErrorActionPreference
    $ErrorActionPreference = "Continue"
    $lines = [System.Collections.Generic.List[string]]::new()
    try {
        & $Command 2>&1 | ForEach-Object {
            $line = if ($_ -is [System.Management.Automation.ErrorRecord]) {
                $_.ToString()
            } else {
                [string]$_
            }
            if ($line) {
                $lines.Add($line)
                Write-Host $line
            }
        }
    } finally {
        $ErrorActionPreference = $savedEap
    }
    if ($ReportFile) {
        $lines | Set-Content -Path $ReportFile -Encoding utf8
    }
    return $LASTEXITCODE
}

function Invoke-SnykScan {
    param(
        [string]$Output = "snyk-report.txt"
    )

    if (-not (Get-Command snyk -ErrorAction SilentlyContinue)) {
        Write-Host "ERROR: Snyk CLI not found on PATH." -ForegroundColor Red
        Write-Host "Install:  npm install -g snyk" -ForegroundColor Yellow
        Write-Host "Then:     snyk auth" -ForegroundColor Yellow
        exit 1
    }

    Write-Host ""
    Write-Host "=== Snyk (SCA) ===" -ForegroundColor Cyan
    Write-Host "Target: requirements.txt (via .venv Python resolver)" -ForegroundColor Gray

    # Without --command, Snyk pip resolution ignores == pins and can report stale versions.
    $code = Invoke-ExternalCommand -ReportFile $Output -Command {
        snyk test --file=requirements.txt --package-manager=pip --command="$script:ScanPy"
    }
    Write-Host "Report: $script:ScanRoot\$Output" -ForegroundColor Gray
    if ($code -eq 0) {
        Write-Host "Snyk: no issues reported." -ForegroundColor Green
    } else {
        Write-Host "Snyk: findings may be present (non-zero exit is normal when issues exist)." -ForegroundColor Yellow
    }
    return $code
}

function Invoke-BanditScan {
    param(
        [string]$BanditOutput = "bandit-report.txt",
        [ValidateSet("all", "low", "medium", "high")]
        [string]$Severity = "all",
        [ValidateSet("all", "low", "medium", "high")]
        [string]$Confidence = "all",
        [ValidateSet("txt", "json", "html", "csv", "xml", "yaml")]
        [string]$Format = "txt",
        [switch]$IncludeLow,
        [switch]$ExcludeLow,
        [switch]$HighOnly
    )

    if ($HighOnly) {
        $Severity = "high"
    } elseif ($ExcludeLow -and $Severity -eq "all") {
        $Severity = "medium"
    } elseif ($IncludeLow) {
        $Severity = "low"
    }

    Write-Host ""
    Write-Host "=== Bandit (SAST) ===" -ForegroundColor Cyan
    Write-Host "Targets: app.py, init_db.py (config: bandit.yaml)" -ForegroundColor Gray
    Write-Host "Filters:  severity >= $Severity | confidence >= $Confidence | format: $Format" -ForegroundColor Gray

    $banditArgs = @(
        "-c", "bandit.yaml",
        "-r", "app.py", "init_db.py",
        "-f", $Format,
        "-o", $BanditOutput,
        "-q"
    )
    if ($Severity -ne "all") {
        $banditArgs += @("--severity-level", $Severity)
    }
    if ($Confidence -ne "all") {
        $banditArgs += @("--confidence-level", $Confidence)
    }

    $code = Invoke-ExternalCommand -ReportFile $null -Command {
        & $script:ScanPy -m bandit @banditArgs
    }
    if (Test-Path $BanditOutput) {
        Write-Host "Report: $script:ScanRoot\$BanditOutput" -ForegroundColor Gray
        if ($Format -eq "txt") {
            Get-Content $BanditOutput -Tail 12
        }
    }
    if ($code -eq 0) {
        Write-Host "Bandit: no issues reported for these filters." -ForegroundColor Green
    } elseif ($code -eq 1) {
        Write-Host "Bandit: findings present (exit 1 is normal when issues exist)." -ForegroundColor Yellow
    } else {
        Write-Host "Bandit failed with exit code $code" -ForegroundColor Red
        exit $code
    }
}
