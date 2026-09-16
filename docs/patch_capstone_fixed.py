#!/usr/bin/env python3
"""Patch Capstone_Fixed.docx: consistency fixes + missing appendices B–H."""

from __future__ import annotations

import copy
import sys
from pathlib import Path

from docx import Document
from docx.enum.text import WD_BREAK
from docx.oxml.ns import qn
from docx.shared import Pt

ROOT = Path(__file__).resolve().parent.parent
DOCS = ROOT / "docs"
SOURCE = DOCS / "Solomon_Mupona_R223993C_Capstone_Fixed.docx"
OUTPUT = DOCS / "Solomon_Mupona_R223993C_Capstone_Fixed.docx"

REPLACEMENTS = [
    (
        "security can be engineered from the ground up using exclusively free and open source",
        "security can be engineered from the ground up using free and open-source tools, "
        "complemented by the Snyk free tier for software composition analysis",
    ),
    (
        "Together, these two streams provided objective",
        "Stream 3 — Behavioural Verification: Manual security testing (MFA, CSRF, login lockout, "
        "privacy centre export/deletion) and structured role-based walkthroughs documented in "
        "Appendix F confirmed RBAC enforcement and the three expense approval scenarios in context.\n"
        "Together, these three streams provided objective",
    ),
    (
        "The source code repository was continuously validated through three integrated open-source security tools.",
        "The source code repository was validated through local execution of three integrated security tools "
        "(Bandit, OWASP ZAP, and Snyk CLI). GitHub Actions CI was deferred during evaluation due to billing lockout; "
        "equivalent evidence was captured using scripts/scan_02–scan_04.",
    ),
    ("40 controls traced -35 application-level", "40 controls traced — 36 application-level"),
    ("scripts/scan_04_pip_audit.ps1", "scripts/scan_04_save_remediated_reports.ps1"),
    ("Flask 2.3.2", "Flask 2.3.3"),
    (
        "Items already implemented in this prototype--MFA for privileged roles, Privacy Centre, and CI security scans--should",
        "Items already implemented in this prototype—MFA for privileged roles, Privacy Centre, and local security scan scripts—should",
    ),
    (
        "Encryption: Sensitive data is encrypted both at rest and in transit using TLS and AES-based mechanisms.",
        "Encryption: Passwords are hashed with bcrypt; selected personal fields use Fernet at rest; "
        "communications use TLS in production deployments.",
    ),
    (
        "By embedding compliance with frameworks such as GDPR, NIST SSDF, OWASP ASVS, and POPIA",
        "By aligning design with frameworks such as GDPR, NIST SSDF, OWASP ASVS, and POPIA",
    ),
    (
        "compliant with global best practices",
        "aligned with global best practices",
    ),
    (
        "Due to budget limitations, the solution was built using free and open-source tools:",
        "Due to budget limitations, the solution was built using free and open-source tools (plus Snyk free tier for SCA):",
    ),
    (
        "This will be mitigated through transparent documentation",
        "This was mitigated through transparent documentation",
    ),
    (
        "will be deleted after project completion",
        "was deleted after project completion",
    ),
    (
        "with implementation status recorded as Implemented or Partial.",
        "with all 40 controls recorded as Implemented.",
    ),
    (
        "Status values: Implemented or Partial.",
        "Status values: all 40 controls Implemented.",
    ),
    (
        "Enhance PRIV-04 deletion workflow with self-service automation (optional)",
        "Optional future enhancement: self-service instant deletion without administrator review",
    ),
    (
        "Current administrator-reviewed workflow is implemented; self-service automation is an optional future enhancement",
        "Administrator-reviewed deletion workflow is fully implemented; self-service instant deletion is an optional future enhancement",
    ),
]

AUTH_08_ROW = [
    "AUTH-08",
    "ASVS V2.1",
    "Password retention and reuse prevention",
    "password_retention_days in security_settings; password_history; required_password_change route",
    "Implemented",
    "app.py:get_effective_password_retention_days; docs/PASSWORD_RETENTION.md; Figure 4.10a",
]

APPENDIX_INDEX_E_ROW = ["E", "Automated Security Test Suite (optional)", "Python regression helpers (tests/security_controls_test.py, tests/workflow_test.py)"]


def replace_in_paragraph(paragraph, old: str, new: str) -> bool:
    if old not in paragraph.text:
        return False
    if old in paragraph.text and paragraph.text.strip() == old:
        paragraph.text = new
        return True
    # Preserve run formatting where possible — replace full paragraph text
    full = paragraph.text
    if old in full:
        paragraph.text = full.replace(old, new)
        return True
    return False


def replace_all(doc: Document) -> int:
    count = 0
    for paragraph in doc.paragraphs:
        for old, new in REPLACEMENTS:
            if replace_in_paragraph(paragraph, old, new):
                count += 1
    for table in doc.tables:
        for row in table.rows:
            for cell in row.cells:
                for paragraph in cell.paragraphs:
                    for old, new in REPLACEMENTS:
                        if replace_in_paragraph(paragraph, old, new):
                            count += 1
    return count


def find_auth07_row(table):
    for idx, row in enumerate(table.rows):
        if row.cells and row.cells[0].text.strip() == "AUTH-07":
            return idx, row
    return None, None


def insert_auth08(doc: Document) -> bool:
    for table in doc.tables:
        idx, row = find_auth07_row(table)
        if idx is None:
            continue
        new_row = table.add_row()
        # Move new row to sit after AUTH-07
        tbl = table._tbl
        tr = new_row._tr
        tbl.remove(tr)
        auth_tr = row._tr
        auth_tr.addnext(tr)
        for cell, value in zip(new_row.cells, AUTH_08_ROW):
            cell.text = value
        return True
    return False


def appendix_already_present(doc: Document, marker: str) -> bool:
    return any(marker in p.text for p in doc.paragraphs)


def add_heading(doc: Document, text: str, level: int = 1):
    doc.add_heading(text, level=level)


def add_para(doc: Document, text: str, bold: bool = False):
    p = doc.add_paragraph()
    run = p.add_run(text)
    run.bold = bold
    return p


def add_bullets(doc: Document, items: list[str]):
    for item in items:
        doc.add_paragraph(item, style="List Bullet")


def append_table(doc: Document, headers: list[str], rows: list[list[str]]):
    table = doc.add_table(rows=1 + len(rows), cols=len(headers))
    table.style = "Table Grid"
    for j, h in enumerate(headers):
        table.rows[0].cells[j].text = h
    for i, row in enumerate(rows, start=1):
        for j, val in enumerate(row):
            table.rows[i].cells[j].text = val
    doc.add_paragraph()


def append_elements_from_docx(target: Document, source_path: Path, max_paragraphs: int = 200):
    """Append body elements from another docx (skip first title if duplicate)."""
    if not source_path.exists():
        add_para(target, f"[Source not found: {source_path.name}]")
        return
    source = Document(str(source_path))
    count = 0
    for element in source.element.body:
        if count >= max_paragraphs:
            break
        target.element.body.append(copy.deepcopy(element))
        count += 1


def add_page_break(doc: Document):
    p = doc.add_paragraph()
    run = p.add_run()
    run.add_break(WD_BREAK.PAGE)


def append_missing_appendices(doc: Document):
    if appendix_already_present(doc, "Appendix B:"):
        print("Appendices B+ already present; skipping body append.")
        return

    add_page_break(doc)

    # --- Appendix B ---
    add_heading(doc, "Appendix B: Bandit SAST Guide and Scan Report", 1)
    add_para(doc, "Purpose: Document static application security testing (SAST) using Bandit for Python source code.")
    add_heading(doc, "B.1 Procedure", 2)
    add_bullets(
        doc,
        [
            "Install: .\\.venv\\Scripts\\pip.exe install bandit (included in scan_01_setup_dev_env.ps1).",
            "Configuration: bandit.yaml (excludes tests/docs; triage skips B105, B110, B608).",
            "Baseline scan: .\\scripts\\scan_03_bandit.ps1 -Output bandit-baseline.txt",
            "Remediated scan: .\\scripts\\scan_04_save_remediated_reports.ps1",
            "Targets: app.py, init_db.py",
        ],
    )
    add_heading(doc, "B.2 Findings summary (dissertation Table 4.17)", 2)
    append_table(
        doc,
        ["Severity", "Baseline (Fig. 4.15)", "Post-remediation (Fig. 4.16)"],
        [["High", "0", "0"], ["Medium", "23", "0"], ["Low", "23", "0"]],
    )
    add_para(doc, "Evidence: Figures 4.15–4.16; bandit.yaml; scripts/scan_03_bandit.ps1.")

    add_page_break(doc)

    # --- Appendix C ---
    add_heading(doc, "Appendix C: OWASP ZAP DAST Guide and Scan Report", 1)
    add_para(doc, "Purpose: Dynamic application security testing against the running Flask application on localhost.")
    add_heading(doc, "C.1 Procedure", 2)
    add_bullets(
        doc,
        [
            "Start application: python app.py (port 5001).",
            "Configure ZAP scope to http://127.0.0.1:5001 (Figure 4.18).",
            "Run automated scan; capture baseline (Figure 4.19) and remediated (Figure 4.20) alert summaries.",
            "Verify LOGIN_BLOCKED audit entries during scan (Figure 4.19b).",
        ],
    )
    add_heading(doc, "C.2 Findings summary (dissertation Table 4.18)", 2)
    append_table(
        doc,
        ["Alert level", "Baseline (Fig. 4.19)", "Post-remediation (Fig. 4.20)", "Notes"],
        [
            ["High", "1", "0", "Cleared via security headers and session cookie flags"],
            ["Medium", "4", "3", "Reduced; external font SRI remainder triaged"],
            ["Low", "5", "2", "Server header disclosure reduced"],
            ["Informational", "6", "6", "Session/auth fuzzing probes (expected for DAST)"],
        ],
    )
    add_para(doc, "Detailed ZAP guide: docs/OWASP_ZAP_GUIDE.docx. Evidence: Figures 4.18–4.20, 4.19b.")

    add_page_break(doc)

    # --- Appendix D ---
    add_heading(doc, "Appendix D: Snyk CLI and pip-audit SCA Guide", 1)
    add_para(doc, "Purpose: Software composition analysis of Python dependencies in requirements.txt.")
    add_heading(doc, "D.1 Procedure", 2)
    add_bullets(
        doc,
        [
            "Install Snyk CLI and authenticate (scan_02_snyk.ps1).",
            "Use venv resolver: snyk test --file=requirements.txt --package-manager=pip --command=\".venv\\Scripts\\python.exe\"",
            "Cross-check: pip-audit -r requirements.txt (scan_04_save_remediated_reports.ps1).",
            "Upgrade pinned versions in requirements.txt; re-scan for remediated evidence (Figure 4.22).",
        ],
    )
    add_heading(doc, "D.2 Findings summary (dissertation Table 4.19)", 2)
    append_table(
        doc,
        ["Tool", "Baseline", "Post-remediation", "Action taken"],
        [
            [
                "Snyk CLI",
                "43 issues (20 dependencies, 62 paths)",
                "21 issues, 34 paths (venv resolver)",
                "Upgraded requirements.txt; venv-aware scan command",
            ],
            [
                "pip-audit",
                "Not used at baseline",
                "14 CVEs in 6 packages (cross-check)",
                "Validation after dependency upgrades",
            ],
        ],
    )
    add_para(doc, "Detailed Snyk guide: docs/SNYK_CLI_GUIDE.docx. Evidence: Figures 4.21–4.22.")

    add_page_break(doc)

    # --- Appendix E ---
    add_heading(doc, "Appendix E: Automated Security Test Suite (Optional Developer Aid)", 1)
    add_para(
        doc,
        "Purpose: Optional regression helpers for developers. These automated tests supplement—but do not replace—"
        "the manual PoC evidence in Appendix F.",
    )
    append_table(
        doc,
        ["Script", "Coverage"],
        [
            ["tests/security_controls_test.py", "CSRF rejection, lockout threshold, AUTH-08, MFA redirect, privacy routes, audit RBAC"],
            ["tests/unit_utils.py", "AUTH-01 bcrypt hashing utilities"],
            ["tests/workflow_test.py", "AUTHZ-04 approval workflow (3/3 scenarios)"],
            ["tests/e2e_smoke.py", "IAM-01 / AUTHZ-03 submit expense flow (requires server + DB)"],
            ["tests/smoke_tests.py", "Module import / compile integrity"],
        ],
    )
    add_para(doc, "Run: .\\.venv\\Scripts\\python.exe -m unittest tests.security_controls_test tests.unit_utils -v")

    add_page_break(doc)

    # --- Appendix F ---
    add_heading(doc, "Appendix F: PoC Evaluation Checklist and Manual Test Log", 1)
    add_para(doc, "Purpose: Structured manual security testing and role-based walkthrough protocol (primary behavioural evidence).")
    add_heading(doc, "F.1 Manual security tests", 2)
    append_table(
        doc,
        ["#", "Test ID", "Action", "Expected", "Evidence"],
        [
            ["A1", "LGN-04", "Wrong password 5+ times", "Account lockout", "Audit log / Figure 4.19b"],
            ["A2", "LGN-05", "Privileged login", "MFA email + code", "Figures 4.5–4.6"],
            ["A3", "SEC-01", "Login POST without CSRF", "Rejected", "Manual / security_controls_test"],
            ["A4", "SEC-02", "Login POST invalid CSRF", "Rejected", "Manual / security_controls_test"],
            ["A5", "SEC-03", "Privacy export", "JSON download", "Figure 4.8"],
            ["A6", "SEC-04", "Privacy deletion request", "Admin queue entry", "admin_privacy_requests"],
            ["A7", "AUD-01", "Admin audit logs", "Filtered list", "Figure 4.7"],
            ["A8", "AUTH-01", "Password hashing policy", "Bcrypt documented", "Appendix A / §4.4"],
            ["A9", "AUTH-08", "System Settings retention days", "Setting applies", "Figure 4.10a"],
        ],
    )
    add_heading(doc, "F.2 Role walkthrough summary", 2)
    append_table(
        doc,
        ["Role", "Username", "Scenarios", "Evidence"],
        [
            ["Employee", "Clayton", "Scenario A ($500 approved)", "Figure 4.11"],
            ["Employee", "marketplacebamboo", "Scenarios B ($1,500) and C ($800)", "Figures 4.12–4.13"],
            ["Line Manager", "Solomon", "Final approval Scenario A", "Figure 4.11"],
            ["Line Manager", "sokosolo2211", "Escalate B; reject C", "Figures 4.12–4.13"],
            ["Finance Manager", "Doesntmatter", "Final approval Scenario B", "Figure 4.12"],
            ["Administrator", "Solomon Panganai", "Audit logs, settings, privacy queue", "Figures 4.7, 4.10a"],
        ],
    )
    add_para(doc, "Completed manual test log: Figure 4.14. Full checklist: docs/POC_EVALUATION_CHECKLIST.md.")
    add_para(doc, "Overall PoC verdict: Feasibility demonstrated (40/40 SRTM; all manual security cases passed).")

    add_page_break(doc)

    # --- Appendix G ---
    add_heading(doc, "Appendix G: System Diagrams", 1)
    add_para(doc, "UML and architecture diagrams referenced in Chapter 3:")
    add_bullets(
        doc,
        [
            "Figure 3.1 / §3.2 — Class diagram (User, Expense, Project, AuditLog, Role relationships)",
            "§3.3 — Object diagram (runtime expense approval instance)",
            "§3.4 — Sequence diagram (submit → line manager → finance approval)",
            "§3.5 — Communication diagram (role interactions)",
            "§3.6 — State chart (expense status: pending → approved/rejected; payment state out of PoC scope)",
            "§3.9 — Deployment context (client, Flask app, MySQL, optional Nginx/Gunicorn production stack)",
            "Figure 4.4 — Expense approval flow (proof-of-concept screenshot)",
        ],
    )
    add_para(doc, "Source models and figures are embedded in Chapters 3–4 of this dissertation.")

    add_page_break(doc)

    # --- Appendix H ---
    add_heading(doc, "Appendix H: Installation and Configuration Guide", 1)
    add_heading(doc, "H.1 Local development (Windows)", 2)
    add_bullets(
        doc,
        [
            "Python 3.13+ and MySQL 8.0 required.",
            "Create venv: python -m venv .venv; .\\.venv\\Scripts\\pip install -r requirements.txt",
            "Configure .env (SECRET_KEY, ENCRYPTION_KEY, DB credentials) — see docs/INSTALLATION.md.",
            "Initialize: python init_db.py",
            "Run: python app.py (default http://127.0.0.1:5001)",
        ],
    )
    add_heading(doc, "H.2 Production Docker stack", 2)
    add_bullets(
        doc,
        [
            "Copy ops/production.env.example → ops/production.env; set strong SECRET_KEY and ENCRYPTION_KEY.",
            "Start: docker compose -f docker-compose.prod.yml up -d",
            "Initialize DB: docker compose -f docker-compose.prod.yml exec web python init_db.py",
            "Stack: Gunicorn (ops/gunicorn.conf.py) behind Nginx (ops/nginx.conf).",
            "See docs/PRODUCTION_HARDENING.md for TLS, ENFORCE_HTTPS, and load-test notes.",
        ],
    )
    add_heading(doc, "H.3 Security scan scripts", 2)
    add_bullets(
        doc,
        [
            "scan_01_setup_dev_env.ps1 — venv and tool versions",
            "scan_02_snyk.ps1 — SCA baseline/remediated",
            "scan_03_bandit.ps1 — SAST",
            "scan_04_save_remediated_reports.ps1 — post-remediation reports",
        ],
    )
    add_para(doc, "Full guide: docs/INSTALLATION.md")


def update_appendix_index_table(doc: Document):
    """Add Appendix E row to Table 6.3 if missing."""
    for table in doc.tables:
        texts = [c.text.strip() for row in table.rows for c in row.cells]
        if "Appendix" in texts and "Bandit SAST Guide" in " ".join(texts):
            if any("Automated Security Test" in t for t in texts):
                return
            # Insert after D row
            for i, row in enumerate(table.rows):
                if row.cells[0].text.strip() == "D":
                    new = table.add_row()
                    for cell, val in zip(new.cells, APPENDIX_INDEX_E_ROW):
                        cell.text = val
                    # Move after D
                    tbl = table._tbl
                    tr = new._tr
                    tbl.remove(tr)
                    row._tr.addnext(tr)
                    return


def main():
    if not SOURCE.exists():
        print(f"Missing: {SOURCE}", file=sys.stderr)
        sys.exit(1)

    doc = Document(str(SOURCE))
    n = replace_all(doc)
    print(f"Text replacements applied: {n}")

    if insert_auth08(doc):
        print("Inserted AUTH-08 row in SRTM table.")
    else:
        print("WARNING: AUTH-08 row not inserted (AUTH-07 table not found).")

    update_appendix_index_table(doc)
    append_missing_appendices(doc)

    try:
        doc.save(str(OUTPUT))
        print(f"Saved: {OUTPUT}")
    except PermissionError:
        alt = DOCS / "Solomon_Mupona_R223993C_Capstone_Fixed_patched.docx"
        doc.save(str(alt))
        print(f"Original locked; saved: {alt}")


if __name__ == "__main__":
    main()
