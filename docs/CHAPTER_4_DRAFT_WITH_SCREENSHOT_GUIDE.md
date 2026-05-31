CHAPTER 4: SYSTEM IMPLEMENTATION, VALIDATION, AND DISCUSSION

---

## How to use this guide

This chapter draft is aligned to:
- **Section 1.5** — Proposed solution (functional overview, SPbD controls, SRTM, tooling)
- **Section 1.6.2** — Project objectives (PO1–PO4) and research objectives
- **Appendices** — SRTM, Bandit guide, OWASP ZAP guide, Snyk CLI guide (attach as Word/PDF appendices)

Replace every `[Fill]` placeholder with your measured values, screenshots, and interpretations before final submission.

**Writing rules:**
- Table captions **above** tables; figure captions **below** figures.
- Every screenshot: 2–4 sentences explaining what is visible and why it matters.
- Do not overstate scanner results — verify High/Medium alerts manually.
- Rewrite narrative sections in your own academic voice for anti-plagiarism compliance.

---

## 4.1 Overview

This chapter presents the **implementation outcomes** of the multi-role Expense Management System prototype and the **evidence** gathered during functional, security, and privacy validation. It answers whether the solution proposed in Section 1.5 was built as designed, whether it aligns with Security and Privacy by Design (SPbD) principles, and what constraints were encountered in a Zimbabwean, resource-limited development context.

### 4.1.1 Link to prior chapters

| Chapter | Contribution to Chapter 4 |
|---------|---------------------------|
| Chapter 1 | Problem statement, objectives (PO1–PO4), proposed solution scope |
| Chapter 2 | SPbD theory — GDPR, NIST SSDF, OWASP ASVS relevance to Zimbabwe |
| Chapter 3 | Architecture, control design, SRTM structure, module specifications |
| **Chapter 4** | What was built, how it was tested, objective-by-objective evaluation |

### 4.1.2 Mapping to project objectives

Table 4.0 Project Objective Traceability (fill status after final testing)

| ID | Project / research objective | Chapter 4 section(s) | Primary evidence |
|----|------------------------------|----------------------|------------------|
| **PO1 / RO1** | Explore international SPbD frameworks (NIST SSDF, OWASP ASVS, GDPR) and assess relevance to Zimbabwe | 4.2, 4.5, 4.9 | Framework references in SRTM (Appendix A); local constraint discussion in 4.8.4 |
| **PO2 / RO2** | Design and develop prototype embedding SPbD (RBAC, encryption, audit, privacy) | 4.3, 4.4, 4.6 | Module screenshots; automated test results (Tables 4.21–4.22); SRTM (Appendix A) |
| **PO3 / RO3** | Document development process, technical/organisational/regulatory challenges | 4.6, 4.8.4 | Implementation plan; deployment issues; tooling constraints (Section 1.5.4) |
| **PO4 / RO4** | Evaluate alignment using SRTM and stakeholder feedback | 4.5, 4.7, 4.9 | Appendix A (SRTM); evaluation tables 4.14–4.16; objective synthesis 4.9.2 |
| **PO5 / RO5** | Recommend strategies for SPbD adoption among Zimbabwean developers | 4.8.5, 4.11 | Recommendations table 4.23; transition to Chapter 5 |

### 4.1.3 Mapping to proposed solution (Section 1.5)

| Proposed solution element (§1.5) | Implemented in prototype | Chapter 4 evidence |
|----------------------------------|--------------------------|-------------------|
| **1.5.1** User authentication & RBAC | Four roles: Employee, Line Manager, Finance Manager, Administrator | §4.4 test cases LGN/SGN; Figure 4.15 role dashboards |
| **1.5.1** Expense submission & approval workflow | Submit → line manager review → finance final (high value) | §4.4 APR tests; `workflow_test.py` 3/3 pass |
| **1.5.1** Audit logging | DB + rotating file logs, IP, redaction | §4.4 AUD tests; Figure 4.14 |
| **1.5.1** Privacy features | Consent, minimisation, privacy centre export/delete request | §4.5.4; Figure 4.12 |
| **1.5.2** Secure authentication | Bcrypt, sessions, MFA (privileged roles), lockout | §4.5; `security_controls_test.py` |
| **1.5.2** Encryption | Fernet at rest; TLS-ready (HTTPS env flag) | SRTM DATA-01, SESS-06; Appendix A |
| **1.5.2** Input validation & sanitisation | Parameterised SQL, HTML encoding | Bandit B608 interpretation §4.5.3 |
| **1.5.2** Audit trails | Login, approvals, CSRF failures, privacy export | Audit log screenshots |
| **1.5.3** SRTM | 39 controls traced (35 app + 4 CI) | **Appendix A** — full matrix |
| **1.5.4** Tooling | Flask, MySQL, Bandit, ZAP, Snyk, GitHub Actions | §4.2, §4.5, Appendices B–D |

### 4.1.4 Evidence model

Evidence is presented in five forms:

1. **Configuration** — hardware/software environment (§4.2)
2. **Implementation** — modules, algorithms, interfaces (§4.3–4.4)
3. **Automated testing** — unit, workflow, security control scripts (§4.4.6)
4. **Security scanning** — Bandit, ZAP, Snyk (§4.5; Appendices B–D)
5. **Stakeholder evaluation** — acceptability scores (§4.7)

---

## 4.2 Development environment and tooling

This section supports **PO3** (documenting process and constraints) and **§1.5.4** (free/open-source tooling).

### 4.2.1 Hardware specification

**Table 4.1** Computer specifications used in the study

| Item | Minimum requirement | Actual used | Comment |
|------|---------------------|-------------|---------|
| Processor | Intel Core i3 / AMD equivalent | [Fill] | Flask, MySQL, ZAP concurrent use |
| RAM | 8 GB | [Fill] | Browser + DB + scanner |
| Storage | 256 GB SSD | [Fill] | Logs, reports, Docker optional |
| OS | Windows 10/11 or Linux | [Fill] | Primary dev environment |
| Network | Stable internet/LAN | [Fill] | Package installs, optional CI |

**Figure 4.1:** Development machine properties / system information.

### 4.2.2 Software stack and security tools

Aligned to **§1.5.4 Proposed solution**:

| Layer | Technology | Version tested | Purpose |
|-------|------------|----------------|---------|
| Backend | Python / Flask | [Fill] | Application logic |
| Database | MySQL | 8.0 | Persistent storage |
| Frontend | Bootstrap, JavaScript, Chart.js | [Fill] | UI and dashboards |
| WSGI (prod) | Gunicorn + Nginx | [Fill] | Production hardening |
| **SAST** | Bandit | [Fill] | Python static analysis — **Appendix B** |
| **DAST** | OWASP ZAP | [Fill] | Runtime web testing — **Appendix C** |
| **SCA** | Snyk CLI + pip-audit | [Fill] | Dependency vulnerabilities — **Appendix D** |
| CI | GitHub Actions | [Fill] | Automated tests + security scans |
| VCS | Git / GitHub | [Fill] | Version control |

**Figure 4.2:** Terminal showing virtual environment, Python version, and tool versions.

### 4.2.3 Browser compatibility (optional)

**Table 4.2** Desktop browser matrix

| Browser | Version | Workflow tested | Result |
|---------|---------|-----------------|--------|
| Chrome | [Fill] | Full role journeys | [Pass/Issue] |
| Microsoft Edge | [Fill] | Full role journeys | [Pass/Issue] |
| Firefox | [Fill] | Auth + reports | [Pass/Issue] |

**Figure 4.3:** Responsive dashboard on desktop and mobile (if tested).

### 4.2.4 Zimbabwean context and constraints (narrative to write)

Discuss how the following shaped implementation (supports **PO1**, **PO3**, **PO5**):

- No prior formal secure-development training — learning curve for OWASP/NIST/GDPR mapping
- Budget limits — free tools only (Bandit, ZAP, Snyk free tier, GitHub free tier)
- Immature local privacy legislation — GDPR used as **reference framework**, not legal compliance claim
- Limited commercial SAST/SCA/pen-test services — reliance on open-source scanners and manual review
- Intermittent connectivity — local MySQL, offline-capable dev workflow

---

## 4.3 System development process

This section implements **Chapter 4 requirement: system development process** and **PO3**.

### 4.3.1 Development methodology

The prototype was built **iteratively**:

1. Core authentication and RBAC
2. Expense submission and approval workflow
3. Audit logging and admin modules
4. Privacy centre and security hardening (MFA, CSRF, lockout)
5. Production bundle (Docker, Gunicorn, Nginx, CI)
6. Security validation and SRTM completion

Each increment was followed by manual testing and, where available, automated scripts.

### 4.3.2 Implementation phases

**Table 4.3** Implementation plan (from §1.5 and actual project timeline)

| Phase | Activity | Duration | Status | Evidence |
|-------|----------|----------|--------|----------|
| 1 — Planning | Requirements, SRTM categories, role model | [Fill] | Done | Chapter 3 artefacts |
| 2 — Core build | Auth, RBAC, expense CRUD | [Fill] | Done | Figures 4.15–4.18 |
| 3 — Workflow | Line manager routing, finance escalation | [Fill] | Done | `workflow_test.py` |
| 4 — Security | MFA, CSRF, encryption, lockout | [Fill] | Done | `security_controls_test.py` |
| 5 — Privacy | Consent, export, deletion request | [Fill] | Partial | PRIV-04 partial in SRTM |
| 6 — Validation | Bandit, ZAP, Snyk, stakeholder feedback | [Fill] | [Fill] | Appendices A–D |
| 7 — Documentation | Guides, CI, dissertation write-up | [Fill] | In progress | This chapter |

### 4.3.3 Version control and CI/CD

- Repository: GitHub (`expense-management-system`)
- Workflows: `tests.yml` (smoke, unit, e2e), `security-scan.yml` (Bandit, pip-audit)
- Branch strategy: [Fill — e.g. main branch, feature branches]

**Figure 4.4:** GitHub Actions workflow run showing test pass (optional screenshot).

---

## 4.4 System design and key algorithms

This section implements **Chapter 4 requirement: algorithms used**.

Describe logic in prose; use pseudocode or flowcharts where helpful. Do **not** paste large code blocks — reference `app.py` and cite Appendix A (SRTM) for control IDs.

### 4.4.1 Role-based access control (RBAC)

Four roles with least-privilege boundaries:

| Role | Primary duty |
|------|--------------|
| Employee | Submit and track own expenses |
| Line Manager | Review assigned expenses; final approve below threshold |
| Finance Manager | Final approve high-value / escalated claims |
| Administrator | User governance, audit, settings (no expense approval) |

**Algorithm (authorisation check):**

```
ON each protected request:
  IF session invalid → redirect to login
  IF route requires role R AND user.role ∉ allowed_roles → deny + audit log
  IF resource-level check (expense owner / line_manager_id) fails → deny
```

**Figure 4.5:** RBAC permission flow diagram (draw in Word/diagram tool).

### 4.4.2 Expense approval workflow

```
Employee submits expense (status = pending)
  → resolve line_manager_id (project → user manager → category → department)
  → notify line manager

Line Manager reviews:
  IF amount < FINANCE_THRESHOLD → approve → status = approved
  IF amount ≥ FINANCE_THRESHOLD → escalate (comments only) → status stays pending

Finance Manager reviews pending (especially escalated):
  → approve → status = approved
  OR reject → status = rejected
```

**Figure 4.6:** Expense workflow state diagram.

### 4.4.3 Line manager resolution algorithm

Priority order when assigning reviewer:

1. Project manager (if project selected)
2. Employee's assigned line manager
3. Category default line manager
4. First active line manager in same department

### 4.4.4 Authentication and session algorithm

```
Login:
  IF account locked (failed attempts) → block
  IF password valid AND account active:
    IF privileged role AND MFA enabled → pending MFA session
    ELSE → create server-side session record + CSRF token

Each subsequent request:
  Validate session token in user_sessions table
  Refresh sliding expiry (default 30 minutes)
  Validate CSRF on POST/PUT/DELETE
```

### 4.4.5 Privacy and audit algorithms

- **Consent:** recorded in `consent_logs` at registration
- **Audit:** every security-relevant action → `audit_logs` + file log with redaction
- **Export:** user POST → JSON bundle of profile, expenses, consents, audit activity
- **Delete request:** user POST → `privacy_requests` row (admin completion manual — partial control)

---

## 4.5 System interfaces and screenshots

This section implements **Chapter 4 requirement: screenshots / system interfaces**.

### 4.5.1 Authentication module

| Figure | Screen | What to explain |
|--------|--------|-----------------|
| **4.7** | Login page | Email/password, CSRF, lockout message |
| **4.8** | Registration + consent checkbox | Data minimisation, inactive until admin activates |
| **4.9** | MFA verification | Privileged role second factor |
| **4.10** | Forgot / reset password | Token-based recovery |

### 4.5.2 Role dashboards

| Figure | Screen | Role |
|--------|--------|------|
| **4.11** | Employee dashboard | Own expense stats |
| **4.12** | Line Manager dashboard | Pending approvals, delegation |
| **4.13** | Finance Manager dashboard | Escalated pipeline, reports link |
| **4.14** | Administrator dashboard | Security posture widgets |

### 4.5.3 Expense workflow interfaces

| Figure | Screen | What to explain |
|--------|--------|-----------------|
| **4.15** | New expense form | Category, project, receipt upload |
| **4.16** | Expense list (role-scoped) | Employee vs manager view difference |
| **4.17** | Approve / reject modal | Comments, audit trail trigger |
| **4.18** | Expense detail + receipt | Authorisation on receipt download |

### 4.5.4 Administration and compliance

| Figure | Screen | What to explain |
|--------|--------|-----------------|
| **4.19** | Manage users | Role assignment, activation |
| **4.20** | Audit logs | Filters, suspicious activity |
| **4.21** | Financial audit view | Expense-related events |
| **4.22** | Privacy centre | Export and deletion request |

---

## 4.6 Functional and integration testing

Supports **PO2** (prototype validation) and **§1.5.1** functional overview.

### 4.6.1 Test approach

Risk-informed order: authentication → authorisation → expense workflow → audit → privacy.

### 4.6.2 Module test cases (manual + automated)

Fill **Actual Result** and **Status** from your testing.

**Table 4.4** Login module (LGN)

| Test ID | Scenario | Expected | Actual | Status | Evidence |
|---------|----------|----------|--------|--------|----------|
| LGN-01 | Valid login (employee) | Dashboard | [Fill] | [Fill] | Fig 4.7 |
| LGN-02 | Invalid password | Error + audit | [Fill] | [Fill] | — |
| LGN-03 | Inactive account | Blocked + admin alert | [Fill] | [Fill] | — |
| LGN-04 | Lockout after 5 failures | Temporary block | Automated pass | Pass | `security_controls_test.py` |
| LGN-05 | MFA for line manager | Redirect to MFA | Automated pass | Pass | `security_controls_test.py` |

**Table 4.5** Registration and activation (SGN)

| Test ID | Scenario | Expected | Actual | Status |
|---------|----------|----------|--------|--------|
| SGN-01 | New registration | Inactive account + consent logged | [Fill] | [Fill] |
| SGN-02 | Duplicate email | Validation error | [Fill] | [Fill] |
| SGN-03 | Admin activates user | Login succeeds | [Fill] | [Fill] |

**Table 4.6** Expense workflow (EXP / APR)

| Test ID | Scenario | Expected | Actual | Status |
|---------|----------|----------|--------|--------|
| EXP-01 | Submit valid expense | status = pending | Automated pass | Pass |
| APR-01 | LM approves low value | status = approved | Automated pass | Pass |
| APR-02 | LM escalates high value | status = pending | Automated pass | Pass |
| APR-03 | Finance final approve | status = approved | Automated pass | Pass |
| APR-04 | LM rejects | status = rejected | Automated pass | Pass |

**Table 4.7** Security controls (SEC)

| Test ID | Scenario | Expected | Status | Script |
|---------|----------|----------|--------|--------|
| SEC-01 | CSRF missing token | Rejected | Pass | `security_controls_test.py` |
| SEC-02 | CSRF wrong token | Rejected | Pass | `security_controls_test.py` |
| SEC-03 | Privacy JSON export | Valid JSON | Pass | `security_controls_test.py` |
| SEC-04 | Delete request stored | privacy_requests row | Pass | `security_controls_test.py` |

### 4.6.3 Automated test summary

**Table 4.8** Automated test execution results (record date: [Fill])

| Script | Purpose | Result |
|--------|---------|--------|
| `tests/smoke_tests.py` | All Python files compile | Pass |
| `tests/unit_utils.py` | Bcrypt password utilities | Pass |
| `tests/workflow_test.py` | Expense approval paths (3 scenarios) | 3/3 Pass |
| `tests/security_controls_test.py` | MFA, CSRF, lockout, privacy | 7/7 Pass |
| `tests/e2e_smoke.py` | HTTP login + submit expense | [Fill] |

**Figure 4.23:** Terminal output of `security_controls_test.py` and `workflow_test.py`.

---

## 4.7 Security and privacy validation (SAST, DAST, SCA)

Supports **PO4**, **§1.5.2**, and **§1.5.3 SRTM evaluation**.

Detailed procedures are in appendices — **summarise results here**, attach full guides in appendices.

### 4.7.1 Defence-in-depth approach

| Layer | Tool | Type | Appendix |
|-------|------|------|----------|
| Source code | Bandit | SAST | **Appendix B** |
| Running application | OWASP ZAP | DAST | **Appendix C** |
| Dependencies | Snyk CLI + pip-audit | SCA | **Appendix D** |
| Requirements traceability | SRTM (39 controls) | Manual mapping | **Appendix A** |
| Functional security | Automated Python tests | Behavioural | §4.6.3 |

### 4.7.2 SRTM evaluation summary

The full **Security Requirements Traceability Matrix** is in **Appendix A**. Summarise in the chapter:

**Table 4.9** SRTM summary by category

| Category | Controls | Implemented | Partial | Not implemented |
|----------|:--------:|:-----------:|:-------:|:---------------:|
| Identity & Access Management | 4 | 4 | 0 | 0 |
| Authentication & Credential Security | 7 | 7 | 0 | 0 |
| Authorization & Access Control | 4 | 4 | 0 | 0 |
| Session & Request Security | 6 | 6 | 0 | 0 |
| Data Protection | 7 | 7 | 0 | 0 |
| File Upload Security | 4 | 4 | 0 | 0 |
| Audit, Monitoring & Alerting | 7 | 7 | 0 | 0 |
| Privacy & Compliance | 4 | 3 | 1 | 0 |
| Secure Configuration | 2 | 2 | 0 | 0 |
| Production / CI | 4 | 4 | 0 | 0 |
| **Total** | **39** | **38** | **1** | **0** |

**Partial control:** PRIV-04 — automated data deletion (deletion is requested and tracked; admin completes manually). Document as limitation in §4.10.

**Sample narrative:**

> The SRTM demonstrates that 38 of 39 controls are fully implemented, with one partial control (PRIV-04) reflecting a deliberate workflow handoff rather than fully automated erasure. Framework alignment spans NIST SSDF (secure development practices), OWASP ASVS (authentication, session, access control), and GDPR-inspired privacy features adapted to a Zimbabwean SaaS context where formal data-protection enforcement remains evolving.

### 4.7.3 Static analysis — Bandit (SAST)

**Procedure:** See **Appendix B** (Bandit guide).

**Table 4.10** Bandit results summary

| Metric | Value | Date |
|--------|-------|------|
| Lines scanned | [Fill] | [Fill] |
| High | [Fill] | |
| Medium | [Fill] | |
| Low | [Fill] | |

**Table 4.11** Bandit finding interpretation

| Rule | Observation | Action |
|------|-------------|--------|
| B608 | SQL query construction flagged | Verified parameterised queries in use |
| B110 | try/except/pass | Reviewed; logging added where needed |
| [Fill] | [Fill] | [Fill] |

**Figures 4.24–4.26:** Bandit command, summary output, sample finding.

### 4.7.4 Dynamic analysis — OWASP ZAP (DAST)

**Procedure:** See **Appendix C** (OWASP ZAP guide).

**Table 4.12** ZAP findings summary

| Alert category | Risk | Count | Remediation | Retest |
|----------------|------|-------|-------------|--------|
| [Fill] | High/Med/Low | [Fill] | [Fill] | Open/Closed |

**Figures 4.27–4.30:** ZAP scope, alert summary, detail, post-remediation.

**Note:** CSRF rejection by the application may appear as failed scan POSTs — document as **expected secure behaviour** (SESS-05).

### 4.7.5 Dependency analysis — Snyk / pip-audit (SCA)

**Procedure:** See **Appendix D** (Snyk CLI guide).

**Table 4.13** Dependency scan summary

| Tool | Critical/High | Medium | Low | Report location |
|------|---------------|--------|-----|-----------------|
| pip-audit (CI) | [Fill] | [Fill] | [Fill] | GitHub artifact |
| Snyk CLI | [Fill] | [Fill] | [Fill] | Appendix D |

**Figure 4.31:** Snyk or pip-audit terminal output.

### 4.7.6 Privacy validation evidence

Connect to **§1.5.1** privacy features and GDPR principles (reference, not compliance claim):

| Principle | Implementation | Evidence |
|-----------|----------------|----------|
| Data minimisation | Required fields only on forms | Fig 4.8, 4.15 |
| Purpose limitation | Role-scoped expense visibility | Fig 4.16 |
| Consent | Registration checkbox + `consent_logs` | Fig 4.8 |
| Access / portability | Privacy centre JSON export | SEC-03 pass |
| Erasure (partial) | Deletion request workflow | SEC-04 pass; PRIV-04 partial |

**Figures 4.32–4.33:** Consent capture; privacy export download.

---

## 4.8 Stakeholder evaluation

Supports **PO4** — structured stakeholder feedback.

### 4.8.1 Evaluation design

[Fill: questionnaire / interview / demo session details]

**Table 4.14** Respondent profile

| Role | Count | % |
|------|-------|---|
| Employee | [Fill] | [Fill] |
| Line Manager | [Fill] | [Fill] |
| Finance Manager | [Fill] | [Fill] |
| Administrator | [Fill] | [Fill] |
| **Total** | [Fill] | 100% |

### 4.8.2 Acceptability results

**Table 4.15** Likert interpretation (1–5)

| Mean range | Interpretation |
|------------|----------------|
| 4.21 – 5.00 | Very high |
| 3.41 – 4.20 | High |
| 2.61 – 3.40 | Moderate |
| 1.81 – 2.60 | Low |
| 1.00 – 1.80 | Very low |

**Table 4.16** Usability and functionality scores

| Criterion | Mean | Interpretation |
|-----------|------|----------------|
| Ease of login and navigation | [Fill] | [Fill] |
| Expense workflow clarity | [Fill] | [Fill] |
| Approval process fairness | [Fill] | [Fill] |
| Trust in security/privacy | [Fill] | [Fill] |
| Audit visibility usefulness | [Fill] | [Fill] |

---

## 4.9 Development challenges and findings

Supports **PO3** and **§1.5.4 constraints**.

### 4.9.1 Problems in manual / legacy process

**Table 4.17** Problem–solution mapping

| Problem | Module / control | Outcome |
|---------|------------------|---------|
| Weak access control | RBAC + session validation | Role-limited data access |
| Poor traceability | Audit logs + attendance | Forensic visibility |
| Slow approvals | Workflow + notifications | Tracked pending → approved path |
| Password recovery friction | Token reset flow | Self-service reset |
| No privacy self-service | Privacy centre | Export + deletion request |

### 4.9.2 Challenges encountered (technical, organisational, regulatory)

**Table 4.18** Implementation challenges

| Challenge | Type | How addressed |
|-----------|------|---------------|
| No formal secure coding training | Organisational | SRTM + OWASP/NIST guides as learning framework |
| Limited budget for commercial tools | Resource | Bandit, ZAP, Snyk free tier, GitHub Actions |
| Immature local privacy law | Regulatory | GDPR as reference; document gaps honestly |
| MFA depends on SMTP | Technical | Configurable; disabled in automated tests |
| Scanner false positives | Technical | Manual verification + risk acceptance register |
| [Fill] | [Fill] | [Fill] |

### 4.9.3 Deployment issues

**Table 4.19** Operational issues during testing

| Issue | Cause | Mitigation |
|-------|-------|------------|
| MySQL auth / port | Local config | Document in INSTALLATION.md |
| Docker not running | Environment | Local Flask fallback |
| SMTP timeouts | Unreachable mail server | Disable MAIL_SERVER for tests |

---

## 4.10 Objective achievement synthesis

Fill **Status** column: **Met / Partially met / Not met** with evidence reference.

**Table 4.20** Final objective assessment

| Objective | Status | Key evidence |
|-----------|--------|--------------|
| **PO1** Explore SPbD frameworks for Zimbabwe | [Fill] | SRTM framework column (Appendix A); §4.2.4 narrative |
| **PO2** Develop SPbD prototype | [Fill] | §4.3–4.5; automated tests §4.6.3 |
| **PO3** Document development challenges | [Fill] | §4.9.2, Table 4.18 |
| **PO4** Evaluate via SRTM + stakeholder feedback | [Fill] | Table 4.9; §4.8; Appendix A |
| **PO5** Recommend SPbD adoption strategies | [Fill] | §4.11, Table 4.21 |

**Sample conclusion paragraph (adapt):**

> The prototype demonstrates that SPbD principles — secure defaults, RBAC, encryption, auditability, and privacy-preserving features — can be embedded in a Flask/MySQL SaaS application using free tooling, even where formal training and commercial security services are unavailable. The SRTM provides auditable traceability from international frameworks to implementation evidence, while stakeholder feedback and multi-layer scanning (Bandit, ZAP, Snyk) support a balanced evaluation rather than tool-driven overclaiming.

---

## 4.11 Recommendations for Zimbabwean developers (PO5)

**Table 4.21** Practical SPbD adoption strategies

| Recommendation | Audience | Rationale | Priority |
|----------------|----------|-----------|----------|
| Adopt free SAST/DAST/SCA triad (Bandit + ZAP + Snyk) | SMEs, student developers | Low cost, maps to ASVS | High |
| Use SRTM from project start, not end | All teams | Traceability during build | High |
| Mandate RBAC + CSRF + session hardening as minimum | SaaS providers | High-impact controls | High |
| Integrate security tests in GitHub Actions | Teams using Git | Continuous assurance | Medium |
| Privacy centre pattern for consent + export | Data-handling apps | GDPR-ready behaviour | Medium |
| Plan for HTTPS/TLS before production | All deployments | §1.5.2 encryption in transit | High |
| Invest in formal secure-development training | Industry / academia | Addresses PO3 gap | Long-term |

---

## 4.12 Limitations and threats to validity

- Prototype is not production-deployed at scale
- Stakeholder sample size: [Fill]
- ZAP/Snyk scope limited to localhost / configured URLs
- PRIV-04 deletion not fully automated
- GDPR referenced as framework — not a claim of legal compliance in Zimbabwe
- Self-developed system — researcher bias in evaluation
- Some security tests use `FLASK_DEBUG=1` for MFA code visibility (test only)

---

## 4.13 Chapter summary

Chapter 4 showed that the proposed multi-role Expense Management System was implemented with SPbD-aligned controls across authentication, RBAC, encryption, audit logging, and privacy features. Functional and automated tests validated core workflows; the SRTM (Appendix A) mapped 39 controls with one partial privacy item; Bandit, OWASP ZAP, and Snyk (Appendices B–D) provided complementary assurance layers. Development challenges reflect real Zimbabwean constraints — limited tooling budget, informal training, and evolving regulation — and informed practical recommendations for wider SPbD adoption.

---

## 4.14 Transition to Chapter 5

Chapter 5 should conclude on: overall objective achievement, contribution to local SaaS practice, limitations, and prioritized future work (automated deletion, workflow enforcement hardening, production TLS deployment, expanded stakeholder study).

---

## APPENDIX CROSS-REFERENCE (attach to dissertation)

| Appendix | Document | Referenced in Chapter 4 |
|----------|----------|-------------------------|
| **Appendix A** | Security Requirements Traceability Matrix (SRTM) | §4.7.2, §4.10, Table 4.9 |
| **Appendix B** | Bandit SAST Guide | §4.7.3, Table 4.10–4.11 |
| **Appendix C** | OWASP ZAP DAST Guide | §4.7.4, Table 4.12 |
| **Appendix D** | Snyk CLI Guide (SCA) | §4.7.5, Table 4.13 |
| **Appendix E** (optional) | Automated test scripts output / CI logs | §4.6.3 |
| **Appendix F** (optional) | Stakeholder questionnaire | §4.8 |

**Repository source files for appendices:**

- `docs/SECURITY_REQUIREMENTS_TRACEABILITY_MATRIX.docx` → Appendix A
- Bandit guide → [attach your Bandit guide document or generate from CI output]
- `docs/OWASP_ZAP_GUIDE.docx` → Appendix C
- `docs/SNYK_CLI_GUIDE.docx` → Appendix D

---

## SCREENSHOT CHECKLIST (updated numbering)

### Environment & process
- [ ] Figure 4.1 — Hardware specs
- [ ] Figure 4.2 — Software/tool versions
- [ ] Figure 4.3 — Browser compatibility (optional)
- [ ] Figure 4.4 — GitHub Actions CI run

### Design
- [ ] Figure 4.5 — RBAC flow diagram
- [ ] Figure 4.6 — Expense workflow diagram

### Interfaces (§4.5)
- [ ] Figures 4.7–4.10 — Auth screens
- [ ] Figures 4.11–4.14 — Role dashboards
- [ ] Figures 4.15–4.18 — Expense workflow UI
- [ ] Figures 4.19–4.22 — Admin / audit / privacy

### Testing & security
- [ ] Figure 4.23 — Automated test terminal output
- [ ] Figures 4.24–4.26 — Bandit
- [ ] Figures 4.27–4.30 — OWASP ZAP
- [ ] Figure 4.31 — Snyk / pip-audit
- [ ] Figures 4.32–4.33 — Privacy consent / export

---

## Anti-plagiarism reminder

- Rewrite all narrative in your own voice.
- Replace every `[Fill]` with your data.
- Cite NIST SSDF, OWASP ASVS, GDPR where frameworks are referenced.
- State clearly: frameworks used for **design guidance**, not legal certification.
