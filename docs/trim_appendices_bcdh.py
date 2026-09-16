#!/usr/bin/env python3
"""Keep only Appendices B, C, D, H in the standalone appendices document."""

from __future__ import annotations

import sys
from pathlib import Path

from docx import Document
from docx.enum.text import WD_BREAK
from docx.oxml import OxmlElement
from docx.oxml.ns import qn
from docx.shared import Pt

DOCS = Path(__file__).resolve().parent
DEFAULT_TARGET = DOCS / "Solomon_Mupona_R223993C_Capstone_Appendices_new.docx"

OVERVIEW = [
    ["B", "Bandit SAST Guide and Scan Report", "Listings B.1–B.2, Table B.1, Figures B.1–B.2"],
    ["C", "OWASP ZAP DAST Guide and Scan Report", "Listings C.1–C.2, Table C.1, Figures C.1–C.4"],
    ["D", "Snyk CLI and pip-audit SCA Guide", "Listings D.1–D.2, Table D.1, Figures D.1–D.2"],
    ["H", "Installation and Configuration Guide", "Listings H.1–H.3, Table H.1"],
]

TITLE_LINES = [
    ("Security by Design in Expense Management Systems", True, 14),
    ("Appendices B, C, D and H", True, 16),
    ("", False, 11),
    ("Solomon Mupona", False, 11),
    ("R223993C", False, 11),
    ("University of Zimbabwe", False, 11),
    ("2026", False, 11),
]


def paragraph_text(element) -> str:
    if element.tag != qn("w:p"):
        return ""
    return "".join(t.text or "" for t in element.iter(qn("w:t"))).strip()


def find_appendix_start(body, letter: str):
    prefix = f"Appendix {letter}:"
    for child in body:
        if child.tag == qn("w:p") and paragraph_text(child).startswith(prefix):
            return child
    return None


def remove_before(body, start_element) -> None:
    for child in list(body):
        if child is start_element:
            break
        if child.tag != qn("w:sectPr"):
            body.remove(child)


def remove_appendix_range(body, first_remove: str, stop_before: str) -> None:
    start = find_appendix_start(body, first_remove)
    stop = find_appendix_start(body, stop_before)
    if start is None:
        return
    removing = False
    for child in list(body):
        if child is start:
            removing = True
        if removing:
            if stop is not None and child is stop:
                break
            if child.tag != qn("w:sectPr"):
                body.remove(child)


def ensure_section_properties(body) -> None:
    if not list(body.iter(qn("w:sectPr"))):
        body.append(OxmlElement("w:sectPr"))


def insert_title_block(doc: Document, before_element) -> None:
    body = doc.element.body
    block = []

    for text, bold, size in TITLE_LINES:
        p = doc.add_paragraph()
        if text:
            run = p.add_run(text)
            run.bold = bold
            run.font.size = Pt(size)
        block.append(p._element)

    intro = doc.add_paragraph(
        "This volume contains appendices B, C, D and H only: security scan guides "
        "(Bandit, OWASP ZAP, Snyk) and the installation guide. Command-line steps appear "
        "as numbered listings in shaded code blocks."
    )
    block.append(intro._element)

    cap = doc.add_paragraph()
    run = cap.add_run("Contents")
    run.bold = True
    run.font.size = Pt(12)
    block.append(cap._element)

    table = doc.add_table(rows=1 + len(OVERVIEW), cols=3)
    table.style = "Table Grid"
    for j, h in enumerate(["Appendix", "Title", "Contents"]):
        table.rows[0].cells[j].text = h
        for para in table.rows[0].cells[j].paragraphs:
            for r in para.runs:
                r.bold = True
    for i, row in enumerate(OVERVIEW, start=1):
        for j, val in enumerate(row):
            table.rows[i].cells[j].text = val
    block.append(table._tbl)

    break_p = doc.add_paragraph()
    break_p.add_run().add_break(WD_BREAK.PAGE)
    block.append(break_p._element)

    for el in block:
        body.remove(el)
    idx = list(body).index(before_element)
    for i, el in enumerate(block):
        body.insert(idx + i, el)


def trim_to_bcdh(path: Path) -> None:
    doc = Document(str(path))
    body = doc.element.body

    start_b = find_appendix_start(body, "B")
    if start_b is None:
        raise RuntimeError("Appendix B not found.")

    remove_before(body, start_b)
    remove_appendix_range(body, "E", "H")

    start_b = find_appendix_start(body, "B")
    insert_title_block(doc, start_b)
    ensure_section_properties(body)

    try:
        doc.save(str(path))
    except PermissionError:
        alt = path.with_name(path.stem + "_BCDH.docx")
        doc.save(str(alt))
        print(f"File locked; saved: {alt}")
        return
    print(f"Saved (B, C, D, H only): {path}")


def main() -> int:
    path = Path(sys.argv[1]) if len(sys.argv) > 1 else DEFAULT_TARGET
    if not path.is_file():
        print(f"Missing: {path}", file=sys.stderr)
        return 1
    trim_to_bcdh(path)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
