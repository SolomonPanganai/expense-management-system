# PoC Evaluation Checklist (Appendix F)

Use this checklist when **you personally test** the prototype in the browser. The dissertation documents **manual testing only** — not automated pytest scripts.

Mark each item after you complete the test. Attach screenshots where noted.

## How to present this in Chapter 4

In Section **4.8**, state that evaluation combined:

1. **Manual security testing** — LGN, SEC, AUD, AUTH cases recorded in this checklist (Figure 4.14)  
2. **Structured role walkthrough** — you log in as each test persona and execute predefined scenarios (Figures 4.11–4.13)  
3. **Security scanner evidence** — Bandit, OWASP ZAP, Snyk (Appendices B–D)  
4. **Explicit limitation** — no independent end-user sample; generalisation is to *feasibility*, not population usability statistics  

---

## Test accounts

| Role | Email | Password |
|------|-------|----------|
| Administrator | `solomonmupona0@gmail.com` | `Admin@123` |
| Line Manager | `solomon.mupona@students.uz.ac.zw` | `Manager@123` |
| Finance Manager | `doesntmatter.chigubu@students.uz.ac.zw` | `Finance@123` |
| Employee | `clayton.john@students.uz.ac.zw` | `Employee@123` |
| Line Manager (Marketing) | `sokosolo2211@gmail.com` | `Manager@123` |
| Employee (Marketing) | `marketplacebamboo@gmail.com` | `Employee@123` |

```powershell
python init_db.py
```

---

## A. Manual security tests (browser / UI)

| # | Test ID | What to do | Expected | Pass? | Evidence |
|---|---------|------------|----------|-------|----------|
| A1 | LGN-04 | Enter wrong password 5+ times for one email | Lockout message | ☐ | Note in log |
| A2 | LGN-05 | Log in as line manager | MFA email + code screen | ☐ | Figures 4.5–4.6 |
| A3 | SEC-01 | POST login without CSRF token | Rejected | ☐ | Optional HTTP note |
| A4 | SEC-02 | POST login with invalid CSRF | Rejected | ☐ | Optional HTTP note |
| A5 | SEC-03 | Privacy centre → export data | JSON/CSV download | ☐ | Figure 4.8 |
| A6 | SEC-04 | Privacy centre → request deletion | Row in admin queue | ☐ | — |
| A7 | AUD-01 | Admin views audit logs | Filtered list | ☐ | Figure 4.7 |
| A8 | AUTH-01 | Review password hashing (profile / policy) | Bcrypt policy documented | ☐ | Text in dissertation |
| A9 | AUTH-08 | Admin → System Settings → `password_retention_days` | Setting saves and applies | ☐ | Figure 4.10a |

**Completed log screenshot for dissertation:** ☐ Capture for **Figure 4.14**

---

## B. SRTM and scanner evidence (artefacts)

| # | Criterion | Artefact | Pass? | Evidence file |
|---|-----------|----------|-------|---------------|
| B1 | SRTM compliance (40 controls) | Table 4.16 | ☐ | Appendix A |
| B2 | Bandit SAST | Local scan | ☐ | Appendix B; Figures 4.15–4.16 |
| B3 | OWASP ZAP DAST | Local scan | ☐ | Appendix C; Figures 4.18–4.20, 4.19b (audit lockout) |
| B4 | Snyk / pip-audit SCA | Local scan | ☐ | Appendix D; Figures 4.21–4.22 |

---

## C. Role-based walkthrough (manual)

### C1 Employee — Clayton

| # | Task | Expected | Pass? | Screenshot |
|---|------|----------|-------|------------|
| C1.1 | Log in | Dashboard loads | ☐ | — |
| C1.2 | Scenario A expense | Approved by LM | ☐ | Figure 4.11 |
| C1.3 | Cannot access admin | Blocked | ☐ | — |

### C2 Employee — marketplacebamboo (Scenarios B & C)

| # | Task | Expected | Pass? | Screenshot |
|---|------|----------|-------|------------|
| C2.1 | Scenario B ($1,500) | FM final approval | ☐ | Figure 4.12 |
| C2.2 | Scenario C ($800) | LM rejection | ☐ | Figure 4.13 |

### C3 Line Manager — Solomon

| # | Task | Expected | Pass? | Screenshot |
|---|------|----------|-------|------------|
| C3.1 | Approve Scenario A | Approved | ☐ | Figure 4.11 |
| C3.2 | Reject Scenario C | Rejected | ☐ | Figure 4.13 |

### C4 Finance Manager — Doesntmatter

| # | Task | Expected | Pass? | Screenshot |
|---|------|----------|-------|------------|
| C4.1 | Approve Scenario B | Approved | ☐ | Figure 4.12 |

### C5 Administrator

| # | Task | Expected | Pass? | Screenshot |
|---|------|----------|-------|------------|
| C5.1 | Audit logs | Entries visible | ☐ | Figure 4.7 |
| C5.2 | System settings | Retention, MFA, encryption toggles | ☐ | Figure 4.10a |
| C5.3 | Activate pending user | Email with temp password | ☐ | ACCOUNT_ACTIVATION.md |

---

## D. PoC acceptability criteria (Table 4.22)

| Criterion | Target | Your result | Primary evidence |
|-----------|--------|-------------|------------------|
| SPbD controls implemented | ≥ 95% SRTM full | | Table 4.16 (40/40) |
| Manual security cases | All pass | | Appendix F; Figure 4.14 |
| Expense workflow | 3 scenarios | | Figures 4.11–4.13 |
| RBAC enforced | No cross-role leakage | | Section C walkthrough |
| Audit traceability | Actions logged | | Figure 4.7 |
| Privacy features | Export + deletion | | Figure 4.8 |

**Overall PoC verdict:** ☐ Feasibility demonstrated ☐ Partially demonstrated ☐ Not demonstrated  

**Evaluator:** Solomon Mupona (researcher)  
**Evaluation date:** _______________  
**Environment:** localhost:5001, Windows, MySQL local  

---

## E. Wording for limitations (Section 4.12)

> External stakeholder surveys were not conducted. PoC evaluation relied on predefined acceptance criteria, **manual testing** recorded in Appendix F, security scanner output (Appendices B–D), and structured role-based walkthroughs performed by the researcher using seeded test accounts. This supports claims about **technical feasibility and SPbD embeddability**, not statistical generalisation to all Zimbabwean SMEs.

---

## F. Optional developer scripts (not dissertation evidence)

Scripts under `tests/` may help during development but are **not cited** as evaluation evidence in the dissertation:

- `tests/security_controls_test.py`, `tests/workflow_test.py` — optional regression helpers only.
