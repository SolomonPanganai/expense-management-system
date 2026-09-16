# Scripts (security scans only)

Run from repo root in **this order**:

```powershell
cd c:\Users\HP\source\repos\expense-management-system

.\scripts\scan_01_setup_dev_env.ps1
.\scripts\scan_02_snyk.ps1
.\scripts\scan_03_bandit.ps1
.\scripts\scan_04_save_remediated_reports.ps1   # after security fixes
.\.venv\Scripts\python.exe docs\embed_scan_screenshots.py
```

| Script | Command |
|--------|---------|
| **scan_01_setup_dev_env.ps1** | `.\scripts\scan_01_setup_dev_env.ps1` |
| **scan_02_snyk.ps1** | `.\scripts\scan_02_snyk.ps1` |
| | `.\scripts\scan_02_snyk.ps1 -Output snyk-baseline.txt` |
| **scan_03_bandit.ps1** | `.\scripts\scan_03_bandit.ps1` |
| | `.\scripts\scan_03_bandit.ps1 -Output bandit-baseline.txt` |
| **scan_04_save_remediated_reports.ps1** | `.\scripts\scan_04_save_remediated_reports.ps1` |

### Bandit options (`scan_03_bandit.ps1`)

| Option | Values | Meaning |
|--------|--------|---------|
| `-Severity` | `all`, `low`, `medium`, `high` | Minimum severity to report (default: `all`) |
| `-Confidence` | `all`, `low`, `medium`, `high` | Minimum confidence to report (default: `all`) |
| `-Format` | `txt`, `json`, `html`, … | Report file format (default: `txt`) |
| `-HighOnly` | switch | Only **HIGH** severity (shorthand) |
| `-ExcludeLow` | switch | **No LOW** — medium and high only |
| `-IncludeLow` | switch | Include low severity and above |

Examples:

```powershell
# Default — all severities and confidence levels
.\scripts\scan_03_bandit.ps1

# Medium and high only (no low)
.\scripts\scan_03_bandit.ps1 -ExcludeLow

# High severity only
.\scripts\scan_03_bandit.ps1 -HighOnly

# Explicit minimum severity / confidence
.\scripts\scan_03_bandit.ps1 -Severity medium -Confidence high

# HTML report for screenshots
.\scripts\scan_03_bandit.ps1 -Format html -Output bandit-report.html
```

**Snyk** must be installed globally: `npm install -g snyk` then `snyk auth`.

**OWASP ZAP** is manual in the ZAP desktop app. See [SECURITY_SCAN_SCREENSHOTS.md](../docs/SECURITY_SCAN_SCREENSHOTS.md).

`_scan_common.ps1` is internal — do not run.
