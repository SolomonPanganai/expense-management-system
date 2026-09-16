# Security scan screenshots (dissertation)

## Baseline vs remediated (captured)

| Figure | File | Status |
|--------|------|--------|
| 4.15 | `figure-4-15-bandit-baseline.png` | Done (23 Low, 23 Medium) |
| 4.16 | `figure-4-16-bandit-remediated.png` | Done (0 issues after triage + hardening) |
| 4.18 | `figure-4-18-zap-scope.png` | Done |
| 4.19 | `figure-4-19-zap-baseline.png` | Done (5 High, 11 Med, 7 Low) |
| 4.19b | `figure-4-19b-zap-login-blocked-audit.png` | Done — `LOGIN_BLOCKED` / lockout evidence |
| 4.20 | `figure-4-20-zap-remediated.png` | Done (0 High, 1 Med, 1 Low, 6 Info) |
| 4.21 | `figure-4-21-snyk-baseline.png` | Done (43 issues) |
| 4.22 | `figure-4-22-snyk-remediated.png` | Done (terminal + pip-audit; see post-edit table) |

Embed all images into Word:

```powershell
.\.venv\Scripts\python.exe docs\embed_all_dissertation_figures.py
```

(Close `CHAPTER_4-6.docx` in Word first. If locked, output saves as `CHAPTER_4-6-with-scans.docx`.)

### Post-edit scan results (latest capture)

| Tool | High | Medium | Low | Info / other |
|------|------|--------|-----|----------------|
| **OWASP ZAP** (Figure 4.20) | 0 | 1 | 1 | 6 |
| **Bandit** (Figure 4.16) | 0 | 0 | 0 | 0 issues |
| **Snyk / pip-audit** (Figure 4.22) | — | — | — | Snyk CLI may still list 43 paths; **pip-audit** after `requirements.txt` upgrades: **14 CVEs in 6 packages** (flask, werkzeug, cryptography, pyjwt, python-dotenv, mysql-connector-python) |

Remaining ZAP items (post-hardening): Subresource Integrity on external fonts (Medium), Server header version leak (Low), plus informational probes (session/auth fuzzing).

---

## First scan (baseline)

```powershell
.\scripts\scan_01_setup_dev_env.ps1
.\scripts\scan_02_snyk.ps1 -Output snyk-baseline.txt
.\scripts\scan_03_bandit.ps1 -Output bandit-baseline.txt
```

ZAP: automated scan → Figures 4.18–4.19. Audit log after scan → Figure 4.19b.

---

## Second scan (remediated — vulnerabilities reduced)

Security hardening applied **without changing business features**:

- HTTP security headers (CSP, no `Server` leak)
- CDN Subresource Integrity (SRI)
- Theme script moved out of inline HTML
- Dependency upgrades in `requirements.txt`
- Bandit triage in `bandit.yaml` (false positives: default settings literals, schema guards, parameterized dynamic SQL)

```powershell
# Reinstall upgraded packages
.\.venv\Scripts\pip.exe install -r requirements.txt --upgrade

# Restart app, then re-scan
python app.py
.\scripts\scan_04_save_remediated_reports.ps1
.\scripts\scan_03_bandit.ps1 -Output bandit-remediated.txt

# ZAP: run automated scan again → screenshot figure-4-20-zap-remediated.png
# Snyk: screenshot terminal → figure-4-22-snyk-remediated.png

.\.venv\Scripts\python.exe docs\embed_scan_screenshots.py
```

### Tables in dissertation (filled by embed script)

**Table 4.17 — Bandit**

| Severity | Baseline | Remediated |
|----------|----------|------------|
| High | 0 | 0 |
| Medium | 23 | 0 |
| Low | 23 | 0 |

**Table 4.18 — ZAP**

| Level | Baseline | Remediated |
|-------|----------|------------|
| High | 5 | 0 |
| Medium | 11 | 1 |
| Low | 7 | 1 |
| Informational | 0 | 6 |

**Table 4.19 — SCA**

| Tool | Baseline | Remediated |
|------|----------|------------|
| Snyk CLI | 43 issues | 14 CVEs in 6 packages (pip-audit; Snyk paths may still show 43 until further upgrades) |

---

## Production note

Default dev bind is `127.0.0.1` (Bandit B104). For Docker/LAN use:

```powershell
$env:FLASK_RUN_HOST="0.0.0.0"
python app.py
```
