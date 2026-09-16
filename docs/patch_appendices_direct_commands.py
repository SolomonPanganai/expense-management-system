#!/usr/bin/env python3
"""Patch Appendices_new.docx: replace scan script paths with direct Bandit/Snyk CLI."""

from __future__ import annotations

import sys
from pathlib import Path

from docx import Document

DOCS = Path(__file__).resolve().parent
TARGET = DOCS / "Solomon_Mupona_R223993C_Capstone_Appendices_new.docx"

REPLACEMENTS = {
    "scripts/scan_03_bandit.ps1 (local execution; GitHub Actions deferred due to billing lockout)": (
        ".\\.venv\\Scripts\\python.exe -m bandit -c bandit.yaml -r app.py init_db.py "
        "(Appendix B, Listing B.2; local execution)"
    ),
    "scripts/scan_04_save_remediated_reports.ps1 (local execution; GitHub Actions deferred due to billing lockout)": (
        "snyk test --file=requirements.txt --package-manager=pip --command=.venv\\Scripts\\python.exe; "
        "pip-audit -r requirements.txt (Appendix D, Listing D.2; local execution)"
    ),
}


def patch_doc(path: Path) -> int:
    doc = Document(str(path))
    count = 0
    for table in doc.tables:
        for row in table.rows:
            for cell in row.cells:
                for para in cell.paragraphs:
                    for old, new in REPLACEMENTS.items():
                        if old in para.text:
                            para.text = para.text.replace(old, new)
                            count += 1
    for para in doc.paragraphs:
        for old, new in REPLACEMENTS.items():
            if old in para.text:
                para.text = para.text.replace(old, new)
                count += 1
    doc.save(str(path))
    return count


def main() -> int:
    path = Path(sys.argv[1]) if len(sys.argv) > 1 else TARGET
    if not path.is_file():
        print(f"Missing: {path}", file=sys.stderr)
        return 1
    n = patch_doc(path)
    print(f"Patched {n} cell(s) in {path.name}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
