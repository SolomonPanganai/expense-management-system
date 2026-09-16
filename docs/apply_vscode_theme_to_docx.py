#!/usr/bin/env python3
"""Re-apply VS Code Dark+ highlighting to existing code blocks in a docx."""

from __future__ import annotations

import sys
from pathlib import Path

from docx import Document
from docx.oxml import OxmlElement
from docx.oxml.ns import qn

sys.path.insert(0, str(Path(__file__).resolve().parent))
from appendix_builder import CODE_FILL, _shade_cell, _write_highlighted_line  # noqa: E402

DEFAULT = Path(__file__).resolve().parent / "Solomon_Mupona_R223993C_Capstone_Appendices_new_BCDH.docx"

_CODE_MARKERS = (
    "python", "pip", "bandit", "snyk", "docker", "npm", "venv", "init_db",
    "requirements.txt", "bandit.yaml", "zap-", "pip-audit", "copy ops",
)


def is_code_table(table) -> bool:
    if len(table.columns) != 1 or not table.rows:
        return False
    text = table.rows[0].cells[0].text.lower()
    return any(m in text for m in _CODE_MARKERS)


def restyle_code_cell(cell) -> None:
    lines = cell.text.split("\n")
    _shade_cell(cell, CODE_FILL)
    tc = cell._tc
    for p in list(cell.paragraphs):
        tc.remove(p._element)
    for line in lines:
        para = cell.add_paragraph()
        _write_highlighted_line(para, line)


def apply_theme(path: Path) -> int:
    doc = Document(str(path))
    count = 0
    for table in doc.tables:
        if not is_code_table(table):
            continue
        restyle_code_cell(table.rows[0].cells[0])
        count += 1
    doc.save(str(path))
    return count


def main() -> int:
    path = Path(sys.argv[1]) if len(sys.argv) > 1 else DEFAULT
    if not path.is_file():
        print(f"Missing: {path}", file=sys.stderr)
        return 1
    try:
        n = apply_theme(path)
        print(f"Restyled {n} code block(s) in {path.name}")
    except PermissionError:
        alt = path.with_name(path.stem + "_dark.docx")
        doc = Document(str(path))
        count = 0
        for table in doc.tables:
            if is_code_table(table):
                restyle_code_cell(table.rows[0].cells[0])
                count += 1
        doc.save(str(alt))
        print(f"File locked; saved {count} styled blocks to {alt.name}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
