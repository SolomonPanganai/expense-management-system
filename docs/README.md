# Documentation

| Document | Description |
|----------|-------------|
| [INSTALLATION.md](INSTALLATION.md) | Local setup, Docker, and configuration |
| [EXPENSE_SCENARIO_GUIDE.md](EXPENSE_SCENARIO_GUIDE.md) | **Figures 4.11–4.13** — prefilled data for 3 expense scenarios + MFA |
| [FLUJO_SOLICITUDES_GASTOS.md](FLUJO_SOLICITUDES_GASTOS.md) | **Español** — flujo quién hace qué (alineado con Figuras 4.11–4.13) |
| `docs/images/figure-4-11-scenario-a.png` … `4-13` | Screenshots for dissertation Figures 4.11–4.13 |
| [TESTING.md](TESTING.md) | Smoke, unit, workflow, and security control tests |
| [SECURITY_SCAN_SCREENSHOTS.md](SECURITY_SCAN_SCREENSHOTS.md) | **Figures 4.15–4.22** — scan screenshots (Bandit, ZAP, Snyk baseline done; `docs/embed_scan_screenshots.py`) |
| [PASSWORD_RESET.md](PASSWORD_RESET.md) | Forgot-password / email reset link flow (security and UX) |
| [ACCOUNT_ACTIVATION.md](ACCOUNT_ACTIVATION.md) | Admin activation, temporary password email, first-login password change |
| [PASSWORD_RETENTION.md](PASSWORD_RETENTION.md) | **AUTH-08** — `password_retention_days` in System Settings (40th SRTM control) |
| [PRODUCTION_HARDENING.md](PRODUCTION_HARDENING.md) | Production stack, Gunicorn, Nginx |
| [CHAPTER_4-6.docx](CHAPTER_4-6.docx) | **Chapters 4–6** — implementation, results, conclusion (Word) |
| [scripts/README.md](../scripts/README.md) | **Security scans** — `scan_01` setup, `scan_02` Snyk, `scan_03` Bandit |
| [CHAPTER_4_DRAFT_WITH_SCREENSHOT_GUIDE.md](CHAPTER_4_DRAFT_WITH_SCREENSHOT_GUIDE.md) | Chapter 4 draft guide with screenshot checklist |
| [SECURITY_REQUIREMENTS_TRACEABILITY_MATRIX.docx](SECURITY_REQUIREMENTS_TRACEABILITY_MATRIX.docx) | Appendix A — SRTM (also embedded in dissertation v5) |
| [SNYK_CLI_GUIDE.docx](SNYK_CLI_GUIDE.docx) | Appendix D — Snyk CLI (SCA) |
| [OWASP_ZAP_GUIDE.docx](OWASP_ZAP_GUIDE.docx) | Appendix C — OWASP ZAP (DAST) |

## Test accounts (manual / dissertation testing)

Real emails only — no `@expenses.local` demo users. MFA mail works on privileged roles.

| Role | Email | Password |
|------|-------|----------|
| Administrator | `solomonmupona0@gmail.com` | `Admin@123` |
| Line Manager | `solomon.mupona@students.uz.ac.zw` | `Manager@123` |
| Finance Manager | `doesntmatter.chigubu@students.uz.ac.zw` | `Finance@123` |
| Employee | `clayton.john@students.uz.ac.zw` | `Employee@123` |
| Line Manager | `sokosolo2211@gmail.com` | `Manager@123` |
| Employee | `marketplacebamboo@gmail.com` | `Employee@123` |

Create accounts and sample data with `python init_db.py` (see [INSTALLATION.md](INSTALLATION.md)).

## Dissertation appendix mapping

| Appendix | Attach |
|----------|--------|
| A | SRTM (in dissertation v5 + `.docx` copy) |
| B | Bandit SAST guide / scan report |
| C | `OWASP_ZAP_GUIDE.docx` + ZAP screenshots |
| D | `SNYK_CLI_GUIDE.docx` + scan output |
| F | [POC_EVALUATION_CHECKLIST.md](POC_EVALUATION_CHECKLIST.md) — **manual** security tests + role walkthrough (dissertation evidence) |
