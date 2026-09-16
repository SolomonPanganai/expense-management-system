# Testing and Maintenance Commands

## Dissertation evaluation = manual testing

Chapters 4–5 document **manual testing** only (browser walkthroughs, Appendix F checklist, security scanner screenshots).  
Use [POC_EVALUATION_CHECKLIST.md](POC_EVALUATION_CHECKLIST.md) as your primary test log.

---

## Manual UI testing accounts

Use `python init_db.py` to (re)create the database and default users (see [INSTALLATION.md](INSTALLATION.md)).

| Role | Email | Password |
|------|-------|----------|
| Administrator | `solomonmupona0@gmail.com` | `Admin@123` |
| Line Manager | `solomon.mupona@students.uz.ac.zw` | `Manager@123` |
| Finance Manager | `doesntmatter.chigubu@students.uz.ac.zw` | `Finance@123` |
| Employee | `clayton.john@students.uz.ac.zw` | `Employee@123` |
| Line Manager | `sokosolo2211@gmail.com` | `Manager@123` |
| Employee | `marketplacebamboo@gmail.com` | `Employee@123` |

---

## Optional developer tests (not dissertation evidence)

```powershell
python tests\unit_utils.py
python tests\security_controls_test.py
python tests\workflow_test.py
$env:PYTHONPATH='.'; python tests\smoke_tests.py
```

---

## Security scanners (Appendices B–D)

Run in order from [scripts/README.md](../scripts/README.md):

```powershell
.\scripts\scan_01_setup_dev_env.ps1
.\scripts\scan_02_snyk.ps1
.\scripts\scan_03_bandit.ps1
```

Screenshot guidance: [SECURITY_SCAN_SCREENSHOTS.md](SECURITY_SCAN_SCREENSHOTS.md) (Bandit, ZAP, Snyk).
