# Expense flow — three scenarios (Figures 4.11–4.13)

Manual walkthrough for dissertation screenshots. Threshold: **USD 1,000**.

## Who does what (two employee / LM pairs)

| Scenario | Employee (submits) | Line Manager (approve/reject) | Finance Manager (B only) |
|----------|-------------------|------------------------------|--------------------------|
| **A** | Clayton — `clayton.john@students.uz.ac.zw` | Solomon — `solomon.mupona@students.uz.ac.zw` | — |
| **B** | Employee — `marketplacebamboo@gmail.com` | Line — `sokosolo2211@gmail.com` | Doesntmatter — `doesntmatter.chigubu@students.uz.ac.zw` |
| **C** | Employee — `marketplacebamboo@gmail.com` | Line — `sokosolo2211@gmail.com` | — |

All passwords: `Employee@123` / `Manager@123` / `Finance@123` (see [docs/README.md](README.md) test accounts).

Before starting:

```powershell
python init_db.py
```

---

## MFA verification codes

**Line Manager** and **Finance Manager** logins require a **6-digit email code** (10 minutes).

| Used in | Email | MFA code (fill when sent) |
|---------|-------|---------------------------|
| Scenario A | `solomon.mupona@students.uz.ac.zw` | __________ |
| Scenarios B & C | `sokosolo2211@gmail.com` | __________ |
| Scenario B only | `doesntmatter.chigubu@students.uz.ac.zw` | __________ |

Employees (Clayton, marketplacebamboo) — **no MFA**.

---

## Shared form values (Submit New Expense)

Use the prefilled URLs below (fields auto-fill; receipt optional; expense date = today).

| Scenario | Prefilled URL |
|----------|---------------|
| **A** | `http://127.0.0.1:5000/expenses/new?scenario=a` |
| **B** | `http://127.0.0.1:5000/expenses/new?scenario=b` |
| **C** | `http://127.0.0.1:5000/expenses/new?scenario=c` |

Categories **Travel** (A, B) and **Transport** (C) do not require a project.

---

## Scenario A — Low value, LM final approval (Figure 4.11 / APR-01)

**Pair:** Clayton → Solomon (Operations)

### 1. Submit (Clayton)

Login: `clayton.john@students.uz.ac.zw` / `Employee@123`

Open: **`http://127.0.0.1:5000/expenses/new?scenario=a`** (form prefilled)

### 2. Approve (Solomon)

Login: `solomon.mupona@students.uz.ac.zw` / `Manager@123` → **MFA** → **Requests** → $500 → **Approve**.

**Screenshot → Figure 4.11**

---

## Scenario B — High value, escalate + FM approval (Figure 4.12 / APR-02, APR-03)

**Pair:** Employee (marketplacebamboo) → Line (sokosolo2211) → Finance (Doesntmatter)

### 1. Submit (Employee)

Login: `marketplacebamboo@gmail.com` / `Employee@123`

Open: **`http://127.0.0.1:5000/expenses/new?scenario=b`** (form prefilled)

### 2. Escalate (Line Manager)

Login: `sokosolo2211@gmail.com` / `Manager@123` → **MFA** → $1500 → **Approve** (escalates to finance).

### 3. Final approve (Finance Manager)

Login: `doesntmatter.chigubu@students.uz.ac.zw` / `Finance@123` → **MFA** → **Approve**.

**Screenshot → Figure 4.12**

---

## Scenario C — Rejection (Figure 4.13 / APR-04)

**Pair:** Employee (marketplacebamboo) → Line (sokosolo2211)

### 1. Submit (Employee)

Login: `marketplacebamboo@gmail.com` / `Employee@123`

Open: **`http://127.0.0.1:5000/expenses/new?scenario=c`** (form prefilled)

### 2. Reject (Line Manager)

Login: `sokosolo2211@gmail.com` / `Manager@123` → **MFA** → $800 → **Reject**.

**Screenshot → Figure 4.13**

---

## Quick checklist (matches seeded UI)

| Scenario | Submitted By | Assigned Reviewer | Reviewed By | Amount | Status | Figure |
|----------|--------------|-------------------|-------------|--------|--------|--------|
| A | Clayton | Solomon | Solomon (LM) | $500 | approved | 4.11 |
| B | Employee | Line | Doesntmatter (FM) | $1,500 | approved | 4.12 |
| C | Employee | Line | Line (LM) | $800 | rejected | 4.13 |

Screenshots are saved under `docs/images/` as `figure-4-11-scenario-a.png`, `figure-4-12-scenario-b.png`, `figure-4-13-scenario-c.png`.

---

## Database setup

```powershell
python init_db.py
```

---

## Tips

- MFA needs working email for Solomon, Line, and Doesntmatter only.
- Expense detail shows **usernames**, not reviewer IDs.
- Spanish flow summary: [FLUJO_SOLICITUDES_GASTOS.md](FLUJO_SOLICITUDES_GASTOS.md)
