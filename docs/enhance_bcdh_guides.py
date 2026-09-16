#!/usr/bin/env python3
"""Rebuild B, C, D, E in BCDH appendices as step-by-step scan/install guides."""

from __future__ import annotations

import copy
import sys
from pathlib import Path

from docx import Document
from docx.enum.text import WD_BREAK
from docx.oxml import OxmlElement
from docx.oxml.ns import qn

# Run from docs/ so appendix_builder imports cleanly
sys.path.insert(0, str(Path(__file__).resolve().parent))
from appendix_builder import (  # noqa: E402
    IMAGES,
    add_bullets,
    add_code_snippet,
    add_heading,
    add_numbered,
    add_page_break,
    add_para,
    add_table,
    embed_figure,
)

DOCS = Path(__file__).resolve().parent
TARGET = DOCS / "Solomon_Mupona_R223993C_Capstone_Appendices_new_BCDH.docx"


def paragraph_text(element) -> str:
    if element.tag != qn("w:p"):
        return ""
    return "".join(t.text or "" for t in element.iter(qn("w:t"))).strip()


def remove_from_appendix_b(doc: Document) -> None:
    body = doc.element.body
    sect_pr = None
    for child in body:
        if child.tag == qn("w:sectPr"):
            sect_pr = copy.deepcopy(child)

    cut = None
    for child in body:
        if child.tag == qn("w:p") and paragraph_text(child).startswith("Appendix B:"):
            cut = child
            break
    if cut is None:
        raise RuntimeError("Appendix B not found.")

    removing = False
    for child in list(body):
        if child is cut:
            removing = True
        if removing and child.tag != qn("w:sectPr"):
            body.remove(child)

    if sect_pr is not None:
        body.append(sect_pr)
    elif not list(body.iter(qn("w:sectPr"))):
        body.append(OxmlElement("w:sectPr"))


def build_appendix_b(doc: Document) -> None:
    add_heading(doc, "Appendix B: Bandit SAST Guide and Scan Report", 1)
    add_para(
        doc,
        "Step-by-step guide for static application security testing (SAST) of Python source code. "
        "Cross-reference: Chapter 4 §4.7.3 and Table 4.17.",
    )

    add_heading(doc, "B.1 What Bandit does", 2)
    add_para(
        doc,
        "Bandit parses Python files for common security issues (hard-coded secrets, weak crypto, "
        "SQL injection patterns, unsafe APIs). In this project the primary targets are app.py and "
        "init_db.py; bandit.yaml excludes tests/, templates/, and other non-application paths.",
    )

    add_heading(doc, "B.2 Prerequisites", 2)
    add_numbered(
        doc,
        [
            "Open PowerShell in the project root (expense-management-system).",
            "Create or activate the virtual environment.",
            "Install project dependencies and Bandit.",
            "Confirm bandit.yaml exists at the project root.",
        ],
    )

    add_heading(doc, "B.3 Install Bandit", 2)
    add_code_snippet(
        doc,
        """python -m venv .venv
.\\.venv\\Scripts\\activate
pip install -r requirements.txt
pip install bandit
.\\.venv\\Scripts\\python.exe -m bandit --version""",
        caption="Listing B.1 — Install Bandit in the project virtual environment",
    )

    add_heading(doc, "B.4 Configuration (bandit.yaml)", 2)
    add_para(doc, "bandit.yaml controls excluded directories and triaged test IDs for the remediated run.")
    add_code_snippet(
        doc,
        """# bandit.yaml — key settings for this project
exclude_dirs:
  - .venv
  - venv
  - tests
  - docs
  - templates
  - static
  - scripts
  - ops
skips:                    # documented triage for post-remediation scan
  - B105                  # hardcoded password strings (test defaults)
  - B110                  # try/except pass (reviewed)
  - B608                  # dynamic SQL (parameterized queries)""",
        caption="Listing B.2 — bandit.yaml excerpt",
    )

    add_heading(doc, "B.5 Scan workflow", 2)
    add_numbered(
        doc,
        [
            "Run a baseline scan on application Python files (Listing B.3).",
            "Save output to bandit-baseline.txt and capture Figure B.1.",
            "Review findings by severity (High → Medium → Low).",
            "Apply code fixes or document triage in bandit.yaml skips.",
            "Re-run with the same command; save bandit-remediated.txt and capture Figure B.2.",
            "Record counts in Table B.1 for Chapter 4 Table 4.17.",
        ],
    )

    add_heading(doc, "B.6 Scan targets — files and folders", 2)
    add_para(
        doc,
        "Use -r followed by file or directory paths. Excluded folders in bandit.yaml are skipped automatically.",
    )
    add_code_snippet(
        doc,
        """# Primary dissertation targets (recommended)
.\\.venv\\Scripts\\python.exe -m bandit -c bandit.yaml -r app.py init_db.py

# Scan one module only
.\\.venv\\Scripts\\python.exe -m bandit -c bandit.yaml -r app.py

# Scan a folder recursively (still honours exclude_dirs in bandit.yaml)
.\\.venv\\Scripts\\python.exe -m bandit -c bandit.yaml -r scripts\\

# Multiple explicit paths
.\\.venv\\Scripts\\python.exe -m bandit -c bandit.yaml -r app.py init_db.py scripts\\list_users.py""",
        caption="Listing B.3 — Scan specific files and folders",
    )

    add_heading(doc, "B.7 Severity and confidence filters", 2)
    add_para(
        doc,
        "Bandit supports minimum severity and confidence thresholds. "
        "Exit code 1 means findings were reported; exit code 0 means none for the selected filters.",
    )
    add_table(
        doc,
        ["Flag", "Values", "Effect"],
        [
            ["--severity-level", "low | medium | high", "Report issues at or above this severity"],
            ["--confidence-level", "low | medium | high", "Report issues at or above this confidence"],
            ["-q / --quiet", "flag", "Only show output file summary (useful for remediated run)"],
        ],
        caption="Table B.1 — Bandit filter options",
    )
    add_code_snippet(
        doc,
        """# Full baseline — all severities and confidence levels (dissertation baseline)
.\\.venv\\Scripts\\python.exe -m bandit -c bandit.yaml -r app.py init_db.py `
  --severity-level low --confidence-level low `
  -f txt -o bandit-baseline.txt

# Medium and above only (exclude Low severity noise)
.\\.venv\\Scripts\\python.exe -m bandit -c bandit.yaml -r app.py init_db.py `
  --severity-level medium --confidence-level medium `
  -f txt -o bandit-medium-plus.txt

# High severity only
.\\.venv\\Scripts\\python.exe -m bandit -c bandit.yaml -r app.py init_db.py `
  --severity-level high --confidence-level high `
  -f txt -o bandit-high-only.txt

# Post-remediation scan (same as baseline filters; triage in bandit.yaml)
.\\.venv\\Scripts\\python.exe -m bandit -c bandit.yaml -r app.py init_db.py `
  --severity-level low --confidence-level low `
  -f txt -o bandit-remediated.txt -q""",
        caption="Listing B.4 — Severity, confidence, and output files",
    )

    add_heading(doc, "B.8 Report formats", 2)
    add_code_snippet(
        doc,
        """# Plain text (default for dissertation screenshots)
-f txt -o bandit-baseline.txt

# JSON (for tooling or CI integration)
-f json -o bandit-baseline.json

# HTML report (browser-readable)
-f html -o bandit-baseline.html""",
        caption="Listing B.5 — Output format options (-f)",
    )

    add_heading(doc, "B.9 Findings summary", 2)
    add_table(
        doc,
        ["Severity", "Baseline", "Post-remediation"],
        [
            ["High", "0", "0"],
            ["Medium", "23", "0"],
            ["Low", "23", "0"],
        ],
        caption="Table B.2 — Bandit results (see Chapter 4 Table 4.17)",
    )

    add_heading(doc, "B.10 Scan evidence", 2)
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
    add_heading(doc, "Appendix C: OWASP ZAP DAST Guide and Scan Report", 1)
    add_para(
        doc,
        "Step-by-step guide for dynamic application security testing (DAST). "
        "Cross-reference: Chapter 4 §4.7.4 and Table 4.18.",
    )

    add_heading(doc, "C.1 What ZAP does", 2)
    add_para(
        doc,
        "OWASP ZAP sends HTTP requests to the running application to detect runtime issues "
        "(security headers, cookie flags, injection probes, session handling). "
        "Use ZAP only on systems you are authorised to test.",
    )

    add_heading(doc, "C.2 Prerequisites", 2)
    add_bullets(
        doc,
        [
            "Application running at http://127.0.0.1:5001.",
            "Database seeded: python init_db.py.",
            "OWASP ZAP Desktop installed, or Docker for CLI baseline (Listing C.2).",
        ],
    )

    add_heading(doc, "C.3 Scan workflow", 2)
    add_numbered(
        doc,
        [
            "Start the Flask application (Listing C.1).",
            "Open OWASP ZAP → define context scope for http://127.0.0.1:5001 (Figure C.1).",
            "Run Automated Scan against the target URL.",
            "Export baseline alert counts by risk level (Figure C.2).",
            "Check audit logs for LOGIN_BLOCKED entries during the scan (Figure C.3).",
            "Apply fixes (security headers, cookie flags); run a second scan (Figure C.4).",
            "Record alert counts in Table C.1 for Chapter 4 Table 4.18.",
        ],
    )

    add_heading(doc, "C.4 Start the application", 2)
    add_code_snippet(
        doc,
        """cd expense-management-system
.\\.venv\\Scripts\\activate
python init_db.py
python app.py
# Browse to http://127.0.0.1:5001""",
        caption="Listing C.1 — Start application for DAST",
    )

    add_heading(doc, "C.5 ZAP Desktop procedure", 2)
    add_numbered(
        doc,
        [
            "Launch OWASP ZAP → Quick Start → Manual Explore or Automated Scan.",
            "Enter URL: http://127.0.0.1:5001 → include in context.",
            "Optional: configure authentication for protected routes (Session Management).",
            "Run Automated Scan; wait for completion.",
            "Review Alerts tab grouped by High / Medium / Low / Informational.",
            "Screenshot alert summary for baseline or remediated evidence.",
        ],
    )

    add_heading(doc, "C.6 Docker baseline (optional CLI)", 2)
    add_code_snippet(
        doc,
        """docker pull ghcr.io/zaproxy/zaproxy:stable
docker run --rm -v ${PWD}/docs:/zap/wrk:rw ghcr.io/zaproxy/zaproxy:stable `
  zap-baseline.py -t http://host.docker.internal:5001 `
  -r docs/zap-baseline-report.html""",
        caption="Listing C.2 — Optional ZAP baseline via Docker",
    )

    add_heading(doc, "C.7 Findings summary", 2)
    add_table(
        doc,
        ["Alert level", "Baseline", "Post-remediation", "Notes"],
        [
            ["High", "1", "0", "Cleared via security headers and session cookie flags"],
            ["Medium", "4", "3", "Reduced; remaining items triaged"],
            ["Low", "5", "2", "Server header disclosure reduced"],
            ["Informational", "6", "6", "Expected DAST fuzzing probes"],
        ],
        caption="Table C.1 — ZAP results (see Chapter 4 Table 4.18)",
    )

    add_heading(doc, "C.8 Scan evidence", 2)
    embed_figure(doc, IMAGES / "figure-4-18-zap-scope.png", "Figure C.1 — ZAP scan scope and target URL")
    embed_figure(doc, IMAGES / "figure-4-19-zap-baseline.png", "Figure C.2 — ZAP baseline alert overview")
    embed_figure(
        doc,
        IMAGES / "figure-4-19b-zap-login-blocked-audit.png",
        "Figure C.3 — Audit log: LOGIN_BLOCKED during ZAP scan",
    )
    embed_figure(doc, IMAGES / "figure-4-20-zap-remediated.png", "Figure C.4 — ZAP post-remediation alert overview")


def build_appendix_d(doc: Document) -> None:
    add_heading(doc, "Appendix D: Snyk CLI and pip-audit SCA Guide", 1)
    add_para(
        doc,
        "Step-by-step guide for software composition analysis (SCA) of Python dependencies. "
        "Cross-reference: Chapter 4 §4.7.5 and Table 4.19.",
    )

    add_heading(doc, "D.1 What Snyk and pip-audit do", 2)
    add_para(
        doc,
        "Snyk CLI checks requirements.txt against known vulnerability databases. "
        "Always use --command with the project virtualenv Python so Snyk resolves the same "
        "package versions as pip install. pip-audit provides an independent cross-check.",
    )

    add_heading(doc, "D.2 Prerequisites", 2)
    add_numbered(
        doc,
        [
            "Snyk account (free tier): https://snyk.io",
            "Node.js 18+ and npm installed.",
            "Python virtual environment with requirements.txt packages installed.",
        ],
    )

    add_heading(doc, "D.3 Scan workflow", 2)
    add_numbered(
        doc,
        [
            "Install and authenticate Snyk CLI (Listing D.1).",
            "Install Python dependencies in .venv (Listing D.2).",
            "Run baseline Snyk scan and save output (Listing D.3; Figure D.1).",
            "Optionally filter by --severity-threshold or export JSON (Listing D.4).",
            "Upgrade pinned versions in requirements.txt; pip install -r requirements.txt.",
            "Re-run Snyk scan (Figure D.2).",
            "Cross-check with pip-audit (Listing D.5).",
            "Record results in Table D.1 for Chapter 4 Table 4.19.",
        ],
    )

    add_heading(doc, "D.4 Install and authenticate Snyk", 2)
    add_code_snippet(
        doc,
        """npm install -g snyk
snyk --version
snyk auth
# Browser opens — log in and authorize the CLI""",
        caption="Listing D.1 — Install and authenticate Snyk CLI",
    )

    add_heading(doc, "D.5 Prepare Python environment", 2)
    add_code_snippet(
        doc,
        """python -m venv .venv
.\\.venv\\Scripts\\activate
pip install -r requirements.txt
# Verify resolver path (used in all snyk test commands below)
.\\.venv\\Scripts\\python.exe --version""",
        caption="Listing D.2 — Python virtual environment for SCA",
    )

    add_heading(doc, "D.6 Run Snyk SCA scan", 2)
    add_para(
        doc,
        "The --command flag must point to the venv Python. Without it, Snyk may ignore == pins in requirements.txt.",
    )
    add_code_snippet(
        doc,
        """# Baseline scan — before dependency upgrades
snyk test --file=requirements.txt --package-manager=pip `
  --command=.venv\\Scripts\\python.exe

# Save terminal output for dissertation evidence
snyk test --file=requirements.txt --package-manager=pip `
  --command=.venv\\Scripts\\python.exe > snyk-baseline.txt

# Post-remediation — after upgrading requirements.txt
pip install -r requirements.txt
snyk test --file=requirements.txt --package-manager=pip `
  --command=.venv\\Scripts\\python.exe > snyk-remediated.txt""",
        caption="Listing D.3 — Snyk test commands (baseline and remediated)",
    )

    add_heading(doc, "D.7 Severity threshold and JSON output", 2)
    add_table(
        doc,
        ["Option", "Example", "Purpose"],
        [
            ["--severity-threshold=high", "snyk test ... --severity-threshold=high", "Fail only on high+ issues"],
            ["--severity-threshold=medium", "snyk test ... --severity-threshold=medium", "Include medium and above"],
            ["--json-file-output", "--json-file-output=snyk-report.json", "Machine-readable report"],
            ["--print-deps", "--print-deps", "List dependency tree in output"],
        ],
        caption="Table D.1 — Useful Snyk CLI options",
    )
    add_code_snippet(
        doc,
        """# Only report high-severity and above
snyk test --file=requirements.txt --package-manager=pip `
  --command=.venv\\Scripts\\python.exe --severity-threshold=high

# Export JSON report
snyk test --file=requirements.txt --package-manager=pip `
  --command=.venv\\Scripts\\python.exe --json-file-output=snyk-baseline.json""",
        caption="Listing D.4 — Severity filter and JSON export",
    )

    add_heading(doc, "D.8 pip-audit cross-check", 2)
    add_code_snippet(
        doc,
        """pip install pip-audit
pip-audit -r requirements.txt
pip-audit -r requirements.txt --format=json -o pip-audit-report.json""",
        caption="Listing D.5 — pip-audit independent verification",
    )

    add_heading(doc, "D.9 Findings summary", 2)
    add_table(
        doc,
        ["Tool", "Baseline", "Post-remediation", "Action taken"],
        [
            [
                "Snyk CLI",
                "43 issues (20 dependencies, 62 paths)",
                "21 issues, 34 paths (venv resolver)",
                "Upgraded requirements.txt; venv-aware --command",
            ],
            [
                "pip-audit",
                "Not used at baseline",
                "14 CVEs in 6 packages",
                "Cross-check after dependency upgrades",
            ],
        ],
        caption="Table D.2 — SCA results (see Chapter 4 Table 4.19)",
    )

    add_heading(doc, "D.10 Scan evidence", 2)
    embed_figure(doc, IMAGES / "figure-4-21-snyk-baseline.png", "Figure D.1 — Snyk CLI baseline dependency scan")
    embed_figure(doc, IMAGES / "figure-4-22-snyk-remediated.png", "Figure D.2 — Snyk CLI post-remediation dependency scan")


def build_appendix_e(doc: Document) -> None:
    add_heading(doc, "Appendix E: Installation and Configuration Guide", 1)
    add_para(doc, "Quick reference for reproducing the proof-of-concept environment.")

    add_heading(doc, "E.1 Local development", 2)
    add_numbered(
        doc,
        [
            "Install Python 3.11+ and MySQL 8.0.",
            "Create virtual environment and install dependencies.",
            "Configure .env (SECRET_KEY, ENCRYPTION_KEY, database credentials).",
            "Initialize database and run the application.",
        ],
    )
    add_code_snippet(
        doc,
        """python -m venv .venv
.\\.venv\\Scripts\\activate
pip install -r requirements.txt
python init_db.py
python app.py
# http://127.0.0.1:5001""",
        caption="Listing E.1 — Local development (Windows)",
    )

    add_heading(doc, "E.2 Docker deployment", 2)
    add_code_snippet(
        doc,
        """docker-compose up -d
docker-compose exec web python init_db.py
# http://localhost:5000""",
        caption="Listing E.2 — Docker quick start",
    )

    add_heading(doc, "E.3 Production stack (optional)", 2)
    add_code_snippet(
        doc,
        """copy ops\\production.env.example ops\\production.env
docker compose -f docker-compose.prod.yml up -d
docker compose -f docker-compose.prod.yml exec web python init_db.py""",
        caption="Listing E.3 — Production compose (Gunicorn + Nginx)",
    )

    add_heading(doc, "E.4 Test accounts", 2)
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
        caption="Table E.1 — PoC test accounts (created by init_db.py)",
    )


def rebuild_guides(path: Path) -> None:
    doc = Document(str(path))
    remove_from_appendix_b(doc)
    build_appendix_b(doc)
    add_page_break(doc)
    build_appendix_c(doc)
    add_page_break(doc)
    build_appendix_d(doc)
    add_page_break(doc)
    build_appendix_e(doc)
    doc.save(str(path))


def main() -> int:
    path = Path(sys.argv[1]) if len(sys.argv) > 1 else TARGET
    if not path.is_file():
        print(f"Missing: {path}", file=sys.stderr)
        return 1
    try:
        rebuild_guides(path)
        print(f"Saved guide-style appendices: {path}")
    except PermissionError:
        alt = path.with_name(path.stem + "_guides.docx")
        doc = Document(str(path))
        remove_from_appendix_b(doc)
        build_appendix_b(doc)
        add_page_break(doc)
        build_appendix_c(doc)
        add_page_break(doc)
        build_appendix_d(doc)
        add_page_break(doc)
        build_appendix_e(doc)
        doc.save(str(alt))
        print(f"File locked; saved: {alt}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
