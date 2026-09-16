#!/usr/bin/env python3
"""Build well-structured Appendices B–H with code snippets and consistent layout."""

from __future__ import annotations

from pathlib import Path

from docx import Document
from docx.enum.text import WD_BREAK
from docx.oxml import OxmlElement
from docx.oxml.ns import qn
from docx.shared import Inches, Pt, RGBColor

ROOT = Path(__file__).resolve().parent.parent
DOCS = ROOT / "docs"
IMAGES = DOCS / "images"

CODE_FONT = "Consolas"
CODE_SIZE = Pt(9.5)
# VS Code Dark+ theme
CODE_FILL = "1E1E1E"
CODE_BORDER = "3E3E42"

_VSC = {
    "default": RGBColor(0xD4, 0xD4, 0xD4),
    "comment": RGBColor(0x6A, 0x99, 0x55),
    "keyword": RGBColor(0x57, 0x9C, 0xD6),
    "string": RGBColor(0xCE, 0x91, 0x78),
    "flag": RGBColor(0x9C, 0xDC, 0xFE),
    "number": RGBColor(0xB5, 0xCE, 0xA8),
    "builtin": RGBColor(0x4E, 0xC9, 0xB0),
}

_SHELL_KEYWORDS = frozenset(
    {
        "python", "pip", "docker", "npm", "snyk", "copy", "cd", "pip-audit",
        "install", "activate", "run", "pull", "auth", "test", "show", "version",
    }
)

_TOKEN_RE = __import__("re").compile(
    r'("[^"]*"|\'[^\']*\'|`|\#\s.*|--[\w-]+|-[\w]|\.\\[^\s]+|https?://[^\s]+|\d+\.\d+\.\d+\.\d+(:\d+)?|\S+)'
)


def add_page_break(doc: Document) -> None:
    p = doc.add_paragraph()
    p.add_run().add_break(WD_BREAK.PAGE)


def add_heading(doc: Document, text: str, level: int = 1) -> None:
    doc.add_heading(text, level=level)


def add_para(doc: Document, text: str) -> None:
    if text.strip():
        doc.add_paragraph(text)


def add_bullets(doc: Document, items: list[str]) -> None:
    for item in items:
        doc.add_paragraph(item, style="List Bullet")


def add_numbered(doc: Document, items: list[str]) -> None:
    for item in items:
        doc.add_paragraph(item, style="List Number")


def add_table(
    doc: Document,
    headers: list[str],
    rows: list[list[str]],
    caption: str | None = None,
) -> None:
    if caption:
        cap = doc.add_paragraph()
        run = cap.add_run(caption)
        run.bold = True
        run.font.size = Pt(10)
    table = doc.add_table(rows=1 + len(rows), cols=len(headers))
    table.style = "Table Grid"
    hdr = table.rows[0].cells
    for j, h in enumerate(headers):
        hdr[j].text = h
        for p in hdr[j].paragraphs:
            for r in p.runs:
                r.bold = True
    for i, row in enumerate(rows, start=1):
        for j, val in enumerate(row):
            table.rows[i].cells[j].text = val
    doc.add_paragraph()


def _shade_cell(cell, fill: str = CODE_FILL) -> None:
    tc_pr = cell._tc.get_or_add_tcPr()
    shd = OxmlElement("w:shd")
    shd.set(qn("w:fill"), fill)
    shd.set(qn("w:val"), "clear")
    tc_pr.append(shd)


def _token_color(token: str) -> RGBColor:
    if token.startswith("#"):
        return _VSC["comment"]
    if token.startswith(('"', "'")) or token.startswith("http"):
        return _VSC["string"]
    if token.startswith("--") or (token.startswith("-") and len(token) > 1 and token[1] != "."):
        return _VSC["flag"]
    if token == "`":
        return _VSC["default"]
    if token.startswith(".\\") or token.startswith("./") or "\\" in token or "/" in token:
        return _VSC["string"]
    low = token.lower().rstrip(":")
    if low in _SHELL_KEYWORDS or token.endswith(".py") or token.endswith(".yaml") or token.endswith(".txt"):
        return _VSC["keyword"]
    if token.replace(".", "", 1).isdigit() or __import__("re").match(r"^\d+\.\d+", token):
        return _VSC["number"]
    if token in {"requirements.txt", "bandit.yaml", "init_db.py", "app.py", "docker-compose.yml"}:
        return _VSC["string"]
    return _VSC["default"]


def _write_highlighted_line(para, line: str) -> None:
    para.paragraph_format.space_before = Pt(0)
    para.paragraph_format.space_after = Pt(0)
    para.paragraph_format.left_indent = Inches(0.08)
    if not line.strip():
        run = para.add_run(" ")
        run.font.name = CODE_FONT
        run.font.size = CODE_SIZE
        run.font.color.rgb = _VSC["default"]
        return
    pos = 0
    for match in _TOKEN_RE.finditer(line):
        if match.start() > pos:
            gap = line[pos : match.start()]
            run = para.add_run(gap)
            run.font.name = CODE_FONT
            run.font.size = CODE_SIZE
            run.font.color.rgb = _VSC["default"]
        token = match.group(0)
        run = para.add_run(token)
        run.font.name = CODE_FONT
        run.font.size = CODE_SIZE
        run.font.color.rgb = _token_color(token)
        pos = match.end()
    if pos < len(line):
        run = para.add_run(line[pos:])
        run.font.name = CODE_FONT
        run.font.size = CODE_SIZE
        run.font.color.rgb = _VSC["default"]


def add_code_snippet(doc: Document, code: str, caption: str | None = None) -> None:
    """Monospace code block — VS Code Dark+ styling with basic syntax highlighting."""
    if caption:
        p = doc.add_paragraph()
        run = p.add_run(caption)
        run.bold = True
        run.font.size = Pt(10)

    lines = code.strip().split("\n")
    table = doc.add_table(rows=1, cols=1)
    table.style = "Table Grid"
    cell = table.rows[0].cells[0]
    _shade_cell(cell, CODE_FILL)

    for i, line in enumerate(lines):
        para = cell.paragraphs[0] if i == 0 else cell.add_paragraph()
        _write_highlighted_line(para, line)

    doc.add_paragraph()


def embed_figure(
    doc: Document,
    image_path: Path,
    caption: str,
    width_in: float = 6.0,
) -> None:
    if not image_path.is_file():
        add_para(doc, f"[Image missing: {image_path.name}]")
    else:
        p = doc.add_paragraph()
        p.alignment = 1  # center
        p.add_run().add_picture(str(image_path), width=Inches(width_in))
    cap = doc.add_paragraph()
    cap.alignment = 1
    run = cap.add_run(caption)
    run.italic = True
    run.font.size = Pt(10)
    doc.add_paragraph()


def appendix_opener(doc: Document, letter: str, title: str, purpose: str, chapter_ref: str) -> None:
    add_heading(doc, f"Appendix {letter}: {title}", 1)
    add_para(doc, purpose)
    add_para(doc, chapter_ref)


def build_appendix_b(doc: Document) -> None:
    appendix_opener(
        doc,
        "B",
        "Bandit SAST Guide and Scan Report",
        "Static application security testing (SAST) evidence for Python source files. "
        "This appendix is self-contained for dissertation marking.",
        "Cross-reference: Chapter 4 §4.7.3 and Table 4.17.",
    )

    add_heading(doc, "B.1 Overview", 2)
    add_para(
        doc,
        "Bandit analyses app.py and init_db.py for common Python security anti-patterns. "
        "Two scan cycles were captured: baseline (before remediation) and post-remediation.",
    )

    add_heading(doc, "B.2 Prerequisites", 2)
    add_bullets(
        doc,
        [
            "Python 3.11+ virtual environment with project dependencies installed.",
            "Bandit installed via scan_01_setup_dev_env.ps1 or pip install bandit.",
            "bandit.yaml configuration file at project root.",
        ],
    )

    add_heading(doc, "B.3 Configuration snippet", 2)
    add_code_snippet(
        doc,
        """# bandit.yaml (excerpt)
exclude_dirs:
  - .venv
  - tests
  - docs
  - templates
skips:
  - B105   # hardcoded password strings (triaged)
  - B110   # try/except pass (triaged)
  - B608   # dynamic SQL (parameterized; triaged)""",
        caption="Listing B.1 — Bandit configuration excerpt",
    )

    add_heading(doc, "B.4 Scan commands", 2)
    add_code_snippet(
        doc,
        """# Baseline SAST scan
.\\scripts\\scan_03_bandit.ps1 -Output bandit-baseline.txt

# Post-remediation scan (saved with other reports)
.\\scripts\\scan_04_save_remediated_reports.ps1""",
        caption="Listing B.2 — Bandit scan commands (PowerShell)",
    )

    add_heading(doc, "B.5 Findings summary", 2)
    add_table(
        doc,
        ["Severity", "Baseline", "Post-remediation", "Interpretation"],
        [
            ["High", "0", "0", "No high-severity Python issues"],
            ["Medium", "23", "0", "Resolved via code fixes and documented triage"],
            ["Low", "23", "0", "Resolved via code fixes and documented triage"],
        ],
        caption="Table B.1 — Bandit findings summary (see also Table 4.17)",
    )

    add_heading(doc, "B.6 Scan evidence", 2)
    embed_figure(
        doc,
        IMAGES / "figure-4-15-bandit-baseline.png",
        "Figure B.1 — Bandit baseline scan (findings present before remediation)",
    )
    embed_figure(
        doc,
        IMAGES / "figure-4-16-bandit-remediated.png",
        "Figure B.2 — Bandit post-remediation scan (zero actionable findings)",
    )


def build_appendix_c(doc: Document) -> None:
    appendix_opener(
        doc,
        "C",
        "OWASP ZAP DAST Guide and Scan Report",
        "Dynamic application security testing (DAST) against the running Flask application on localhost.",
        "Cross-reference: Chapter 4 §4.7.4 and Table 4.18.",
    )

    add_heading(doc, "C.1 Overview", 2)
    add_para(
        doc,
        "OWASP Zed Attack Proxy (ZAP) probes the live web application for runtime vulnerabilities "
        "(headers, cookies, session handling, injection probes). ZAP complements Bandit (SAST) and Snyk (SCA).",
    )

    add_heading(doc, "C.2 Prerequisites", 2)
    add_bullets(
        doc,
        [
            "Expense Management System running at http://127.0.0.1:5001.",
            "MySQL initialized with python init_db.py and demo users.",
            "OWASP ZAP Desktop installed (or Docker image for CLI baseline).",
            "Written authorization to scan only systems under researcher control.",
        ],
    )

    add_heading(doc, "C.3 Start the application", 2)
    add_code_snippet(
        doc,
        """cd expense-management-system
.\\venv\\Scripts\\activate          # or: .\\.venv\\Scripts\\activate
python init_db.py
python app.py                        # listens on http://127.0.0.1:5001""",
        caption="Listing C.1 — Start application for DAST",
    )

    add_heading(doc, "C.4 ZAP scan procedure", 2)
    add_numbered(
        doc,
        [
            "Open OWASP ZAP and define context scope for http://127.0.0.1:5001 (Figure C.1).",
            "Run Automated Scan against the target URL.",
            "Capture baseline alert summary before remediation (Figure C.2).",
            "Verify LOGIN_BLOCKED audit entries during scanning (Figure C.3).",
            "Apply security header and cookie fixes; re-scan and capture remediated summary (Figure C.4).",
        ],
    )

    add_heading(doc, "C.5 Docker baseline (optional CLI)", 2)
    add_code_snippet(
        doc,
        """docker pull ghcr.io/zaproxy/zaproxy:stable
docker run --rm -v ${PWD}/docs:/zap/wrk:rw ghcr.io/zaproxy/zaproxy:stable `
  zap-baseline.py -t http://host.docker.internal:5001 -r zap-baseline-report.html""",
        caption="Listing C.2 — Optional ZAP baseline via Docker",
    )

    add_heading(doc, "C.6 Findings summary", 2)
    add_table(
        doc,
        ["Alert level", "Baseline", "Post-remediation", "Notes"],
        [
            ["High", "1", "0", "Cleared via security headers and session cookie flags"],
            ["Medium", "4", "3", "Reduced; remaining items triaged (e.g. external font SRI)"],
            ["Low", "5", "2", "Server header disclosure reduced"],
            ["Informational", "6", "6", "Session/auth fuzzing probes (expected for DAST)"],
        ],
        caption="Table C.1 — OWASP ZAP findings summary (see also Table 4.18)",
    )

    add_heading(doc, "C.7 Scan evidence", 2)
    embed_figure(
        doc,
        IMAGES / "figure-4-18-zap-scope.png",
        "Figure C.1 — OWASP ZAP scan scope and target URL",
    )
    embed_figure(
        doc,
        IMAGES / "figure-4-19-zap-baseline.png",
        "Figure C.2 — OWASP ZAP baseline alert overview",
    )
    embed_figure(
        doc,
        IMAGES / "figure-4-19b-zap-login-blocked-audit.png",
        "Figure C.3 — Audit log: LOGIN_BLOCKED during ZAP scan (lockout evidence)",
    )
    embed_figure(
        doc,
        IMAGES / "figure-4-20-zap-remediated.png",
        "Figure C.4 — OWASP ZAP post-remediation alert overview",
    )


def build_appendix_d(doc: Document) -> None:
    appendix_opener(
        doc,
        "D",
        "Snyk CLI and pip-audit SCA Guide",
        "Software composition analysis (SCA) of Python dependencies in requirements.txt.",
        "Cross-reference: Chapter 4 §4.7.5 and Table 4.19.",
    )

    add_heading(doc, "D.1 Overview", 2)
    add_para(
        doc,
        "Snyk CLI identifies known vulnerabilities in third-party packages. pip-audit provides "
        "an independent cross-check after dependency upgrades.",
    )

    add_heading(doc, "D.2 Prerequisites", 2)
    add_bullets(
        doc,
        [
            "Snyk account (free tier sufficient for academic use).",
            "Node.js 18+ and npm for Snyk CLI installation.",
            "Python virtual environment with requirements.txt dependencies installed.",
        ],
    )

    add_heading(doc, "D.3 Install and authenticate", 2)
    add_code_snippet(
        doc,
        """npm install -g snyk
snyk --version
snyk auth""",
        caption="Listing D.1 — Install Snyk CLI and authenticate",
    )

    add_heading(doc, "D.4 Scan commands", 2)
    add_code_snippet(
        doc,
        """# Baseline / remediated SCA (use venv resolver on Windows)
snyk test --file=requirements.txt --package-manager=pip `
  --command=.venv\\Scripts\\python.exe

# Cross-check with pip-audit
pip-audit -r requirements.txt

# Helper scripts
.\\scripts\\scan_02_snyk.ps1
.\\scripts\\scan_04_save_remediated_reports.ps1""",
        caption="Listing D.2 — SCA scan commands (PowerShell)",
    )

    add_heading(doc, "D.5 Findings summary", 2)
    add_table(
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
                "14 CVEs in 6 packages",
                "Cross-check after dependency upgrades",
            ],
        ],
        caption="Table D.1 — SCA findings summary (see also Table 4.19)",
    )

    add_heading(doc, "D.6 Scan evidence", 2)
    embed_figure(
        doc,
        IMAGES / "figure-4-21-snyk-baseline.png",
        "Figure D.1 — Snyk CLI baseline dependency scan",
    )
    embed_figure(
        doc,
        IMAGES / "figure-4-22-snyk-remediated.png",
        "Figure D.2 — Snyk CLI post-remediation dependency scan",
    )


def build_appendix_e(doc: Document) -> None:
    appendix_opener(
        doc,
        "E",
        "Automated Security Test Suite (Optional Developer Aid)",
        "Optional regression helpers for developers. These supplement — but do not replace — "
        "the manual PoC evidence in Appendix F.",
        "Cross-reference: Chapter 4 §4.8 (automated aids noted as optional).",
    )

    add_heading(doc, "E.1 Test inventory", 2)
    add_table(
        doc,
        ["Script", "Purpose", "Key controls"],
        [
            [
                "security_controls_test.py",
                "Security regression",
                "CSRF, lockout, AUTH-08, MFA redirect, privacy routes, audit RBAC",
            ],
            ["unit_utils.py", "Utility checks", "AUTH-01 bcrypt hashing"],
            ["workflow_test.py", "Approval workflow", "AUTHZ-04 (3/3 scenarios)"],
            ["e2e_smoke.py", "End-to-end smoke", "Submit expense (requires running server)"],
            ["smoke_tests.py", "Integrity", "Module import / compile checks"],
        ],
        caption="Table E.1 — Optional automated test scripts",
    )

    add_heading(doc, "E.2 Run commands", 2)
    add_code_snippet(
        doc,
        """# Fast security + unit checks (no server required)
.\\.venv\\Scripts\\python.exe -m unittest tests.security_controls_test tests.unit_utils -v

# Workflow tests
.\\.venv\\Scripts\\python.exe -m unittest tests.workflow_test -v

# E2E smoke (app must be running on port 5001)
.\\.venv\\Scripts\\python.exe tests\\e2e_smoke.py""",
        caption="Listing E.1 — Run optional automated tests",
    )


def build_appendix_f(doc: Document) -> None:
    appendix_opener(
        doc,
        "F",
        "PoC Evaluation Checklist and Manual Test Log",
        "Primary behavioural evidence for Stream 3 validation (manual security tests and role walkthroughs).",
        "Cross-reference: Chapter 4 §4.8 and Figures 4.11–4.14.",
    )

    add_heading(doc, "F.1 Manual security tests", 2)
    add_table(
        doc,
        ["#", "Test ID", "Action", "Expected result", "Evidence"],
        [
            ["A1", "LGN-04", "Wrong password 5+ times", "Account lockout", "Figure C.3 / audit log"],
            ["A2", "LGN-05", "Privileged login", "MFA email + code", "Figures 4.5–4.6"],
            ["A3", "SEC-01", "Login POST without CSRF", "Rejected", "Appendix E / manual log"],
            ["A4", "SEC-02", "Login POST invalid CSRF", "Rejected", "Appendix E / manual log"],
            ["A5", "SEC-03", "Privacy export", "JSON download", "Figure 4.8"],
            ["A6", "SEC-04", "Privacy deletion request", "Admin queue entry", "Figure 4.8"],
            ["A7", "AUD-01", "Admin audit logs", "Filtered list", "Figure 4.7"],
            ["A8", "AUTH-01", "Password hashing policy", "Bcrypt documented", "Appendix A / §4.4"],
            ["A9", "AUTH-08", "System Settings retention days", "Setting applies", "Figure 4.10a"],
        ],
        caption="Table F.1 — Manual security test checklist",
    )

    add_heading(doc, "F.2 Scanner and SRTM cross-check", 2)
    add_table(
        doc,
        ["#", "Criterion", "Artefact", "Appendix / figure"],
        [
            ["B1", "SRTM (40 controls)", "Table 4.16", "Appendix A"],
            ["B2", "Bandit SAST", "Figures B.1–B.2", "Appendix B"],
            ["B3", "OWASP ZAP DAST", "Figures C.1–C.4", "Appendix C"],
            ["B4", "Snyk / pip-audit SCA", "Figures D.1–D.2", "Appendix D"],
        ],
        caption="Table F.2 — Scanner and traceability evidence map",
    )

    add_heading(doc, "F.3 Role walkthrough summary", 2)
    add_table(
        doc,
        ["Role", "Account", "Scenarios", "Evidence figure"],
        [
            ["Employee", "clayton.john@students.uz.ac.zw", "Scenario A ($500 approved)", "Figure 4.11"],
            ["Employee", "marketplacebamboo@gmail.com", "Scenarios B ($1,500) and C ($800)", "Figures 4.12–4.13"],
            ["Line Manager", "solomon.mupona@students.uz.ac.zw", "Final approval Scenario A", "Figure 4.11"],
            ["Line Manager", "sokosolo2211@gmail.com", "Escalate B; reject C", "Figures 4.12–4.13"],
            ["Finance Manager", "doesntmatter.chigubu@students.uz.ac.zw", "Final approval Scenario B", "Figure 4.12"],
            ["Administrator", "solomonmupona0@gmail.com", "Audit, settings, privacy queue", "Figures 4.7, 4.10a"],
        ],
        caption="Table F.3 — Role-based walkthrough summary",
    )

    add_heading(doc, "F.4 Completed manual test log", 2)
    embed_figure(
        doc,
        IMAGES / "figure-4-14-manual-security-log.png",
        "Figure F.1 — Completed manual security test log",
    )
    add_para(
        doc,
        "Overall PoC verdict: Feasibility demonstrated (40/40 SRTM implemented; all manual security cases passed).",
    )


def build_appendix_g(doc: Document) -> None:
    appendix_opener(
        doc,
        "G",
        "System Diagrams",
        "Index of UML and architecture diagrams supporting the design in Chapter 3.",
        "Cross-reference: Chapter 3 §§3.2–3.6 and §3.9.",
    )

    add_table(
        doc,
        ["Figure / section", "Diagram type", "Description"],
        [
            ["Figure 3.1 / §3.2", "Class diagram", "User, Expense, Project, AuditLog, Role relationships"],
            ["§3.3", "Object diagram", "Runtime expense approval instance"],
            ["§3.4", "Sequence diagram", "Submit → line manager → finance approval"],
            ["§3.5", "Communication diagram", "Role interactions during approval"],
            ["§3.6", "State chart", "Expense status: pending → approved/rejected"],
            ["§3.9", "Deployment diagram", "Client, Flask app, MySQL, production stack"],
            ["Figure 4.4", "Flow screenshot", "Expense approval flow (PoC)"],
        ],
        caption="Table G.1 — System diagram index (full diagrams in Chapters 3–4)",
    )


def build_appendix_h(doc: Document) -> None:
    appendix_opener(
        doc,
        "H",
        "Installation and Configuration Guide",
        "Environment setup for reproducing the proof-of-concept locally or via Docker.",
        "Cross-reference: Chapter 4 §4.2 (technology stack).",
    )

    add_heading(doc, "H.1 Requirements", 2)
    add_bullets(
        doc,
        [
            "Python 3.11+ and pip.",
            "MySQL 8.0 (or MariaDB equivalent).",
            "Optional: Docker Desktop for containerised deployment.",
        ],
    )

    add_heading(doc, "H.2 Local development setup", 2)
    add_numbered(
        doc,
        [
            "Create and activate a virtual environment.",
            "Install dependencies from requirements.txt.",
            "Configure environment variables (SECRET_KEY, ENCRYPTION_KEY, database credentials).",
            "Initialize the database and sample data.",
            "Start the Flask development server.",
        ],
    )
    add_code_snippet(
        doc,
        """python -m venv .venv
.\\.venv\\Scripts\\activate
pip install -r requirements.txt

# Configure .env then:
python init_db.py
python app.py                    # http://127.0.0.1:5001""",
        caption="Listing H.1 — Local development commands (Windows)",
    )

    add_heading(doc, "H.3 Docker deployment (recommended)", 2)
    add_code_snippet(
        doc,
        """docker-compose up -d
docker-compose exec web python init_db.py
# Browser: http://localhost:5000""",
        caption="Listing H.2 — Docker quick start",
    )

    add_heading(doc, "H.4 Production stack (optional)", 2)
    add_code_snippet(
        doc,
        """copy ops\\production.env.example ops\\production.env
docker compose -f docker-compose.prod.yml up -d
docker compose -f docker-compose.prod.yml exec web python init_db.py""",
        caption="Listing H.3 — Production compose (Gunicorn + Nginx)",
    )
    add_bullets(
        doc,
        [
            "Set ENFORCE_HTTPS=1 and SESSION_COOKIE_SECURE=1 behind TLS.",
            "Keep the database on a private network; restrict inbound ports to 80/443.",
        ],
    )

    add_heading(doc, "H.5 Test accounts", 2)
    add_table(
        doc,
        ["Role", "Email", "Password"],
        [
            ["Administrator", "solomonmupona0@gmail.com", "Admin@123"],
            ["Line Manager", "solomon.mupona@students.uz.ac.zw", "Manager@123"],
            ["Finance Manager", "doesntmatter.chigubu@students.uz.ac.zw", "Finance@123"],
            ["Employee", "clayton.john@students.uz.ac.zw", "Employee@123"],
            ["Line Manager (Marketing)", "sokosolo2211@gmail.com", "Manager@123"],
            ["Employee (Marketing)", "marketplacebamboo@gmail.com", "Employee@123"],
        ],
        caption="Table H.1 — PoC test accounts (created by init_db.py)",
    )


def rebuild_appendices_b_through_h(doc: Document) -> None:
    """Append all formatted appendices B–H with page breaks."""
    builders = [
        build_appendix_b,
        build_appendix_c,
        build_appendix_d,
        build_appendix_e,
        build_appendix_f,
        build_appendix_g,
        build_appendix_h,
    ]
    add_page_break(doc)
    for i, builder in enumerate(builders):
        builder(doc)
        if i < len(builders) - 1:
            add_page_break(doc)
