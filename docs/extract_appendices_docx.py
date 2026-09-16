#!/usr/bin/env python3
"""Extract Appendices A–H into a standalone, clearly formatted Word document."""

from __future__ import annotations

import re
import shutil
import sys
from pathlib import Path

from docx import Document
from docx.enum.text import WD_BREAK
from docx.oxml.ns import qn
from docx.shared import Inches, Pt

ROOT = Path(__file__).resolve().parent.parent
DOCS = ROOT / "docs"
DEFAULT_SOURCE = DOCS / "Solomon_Mupona_R223993C_Capstone_Fixed_patched_enriched_v2.docx"
DEFAULT_OUTPUT = DOCS / "Solomon_Mupona_R223993C_Capstone_Appendices.docx"

TITLE_LINES = [
    ("Security by Design in Expense Management Systems", "Title"),
    ("Appendices", "Title"),
    ("", None),
    ("Solomon Mupona", None),
    ("R223993C", None),
    ("University of Zimbabwe", None),
    ("2026", None),
]

APPENDIX_OVERVIEW = [
    ["A", "Security Requirements Traceability Matrix (SRTM)", "40 controls — full traceability tables"],
    ["B", "Bandit SAST Guide and Scan Report", "Listings B.1–B.2, Table B.1, Figures B.1–B.2"],
    ["C", "OWASP ZAP DAST Guide and Scan Report", "Listings C.1–C.2, Table C.1, Figures C.1–C.4"],
    ["D", "Snyk CLI and pip-audit SCA Guide", "Listings D.1–D.2, Table D.1, Figures D.1–D.2"],
    ["E", "Automated Security Test Suite (optional)", "Table E.1, Listing E.1"],
    ["F", "PoC Evaluation Checklist and Manual Test Log", "Tables F.1–F.3, Figure F.1"],
    ["G", "System Diagrams", "Table G.1 — diagram index"],
    ["H", "Installation and Configuration Guide", "Listings H.1–H.3, Table H.1"],
]

START_MARKERS = (
    "Table 6.3 Appendix index",
    "Appendix A:",
)


def paragraph_text(element) -> str:
    if element.tag != qn("w:p"):
        return ""
    return "".join(t.text or "" for t in element.iter(qn("w:t"))).strip()


def find_start_element(body):
    for marker in START_MARKERS:
        for child in body:
            if paragraph_text(child).startswith(marker):
                return child
    return None


def remove_before(body, start_element) -> None:
    removing = False
    for child in list(body):
        if child is start_element:
            removing = True
        if not removing:
            body.remove(child)


def insert_title_page(doc: Document) -> None:
    body = doc.element.body
    block = []

    for text, style_name in TITLE_LINES:
        p = doc.add_paragraph()
        if text:
            run = p.add_run(text)
            if style_name == "Title":
                run.bold = True
                run.font.size = Pt(16 if "Appendices" in text else 14)
        if style_name:
            try:
                p.style = style_name
            except KeyError:
                pass
        block.append(p._element)

    intro = doc.add_paragraph(
        "This volume contains all dissertation appendices as self-contained evidence. "
        "Command-line steps appear as numbered listings in shaded code blocks. "
        "Chapter 4 in the main dissertation summarises results; full procedures and "
        "screenshots are reproduced here for independent assessment."
    )
    block.append(intro._element)

    cap = doc.add_paragraph()
    run = cap.add_run("Contents of appendices")
    run.bold = True
    run.font.size = Pt(12)
    block.append(cap._element)

    overview = doc.add_table(rows=1 + len(APPENDIX_OVERVIEW), cols=3)
    overview.style = "Table Grid"
    headers = ["Appendix", "Title", "Contents"]
    for j, h in enumerate(headers):
        overview.rows[0].cells[j].text = h
        for para in overview.rows[0].cells[j].paragraphs:
            for r in para.runs:
                r.bold = True
    for i, row in enumerate(APPENDIX_OVERVIEW, start=1):
        for j, val in enumerate(row):
            overview.rows[i].cells[j].text = val
    block.append(overview._tbl)

    break_p = doc.add_paragraph()
    break_p.add_run().add_break(WD_BREAK.PAGE)
    block.append(break_p._element)

    for el in block:
        body.remove(el)
    for i, el in enumerate(block):
        body.insert(i, el)


def count_images(doc: Document) -> int:
    return sum(1 for rel in doc.part.rels.values() if "image" in rel.reltype)


def extract_appendices(source: Path, output: Path) -> Path:
    if not source.is_file():
        raise FileNotFoundError(f"Source not found: {source}")

    if output.is_file():
        try:
            output.unlink()
        except PermissionError:
            output = output.with_name(output.stem + "_new.docx")
    shutil.copy2(source, output)

    doc = Document(str(output))
    body = doc.element.body
    start = find_start_element(body)
    if start is None:
        raise RuntimeError("Could not find Appendix A or Table 6.3 in source document.")

    remove_before(body, start)
    insert_title_page(doc)

    doc.save(str(output))
    print(f"Saved: {output}")
    print(f"Embedded images: {count_images(doc)}")

    appendix_heads = [
        paragraph_text(el)
        for el in body
        if re.match(r"^Appendix [A-H]:", paragraph_text(el))
    ]
    print(f"Appendix sections: {len(appendix_heads)}")
    for head in appendix_heads:
        print(f"  - {head}")
    return output


def main() -> int:
    source = Path(sys.argv[1]) if len(sys.argv) > 1 else DEFAULT_SOURCE
    output = Path(sys.argv[2]) if len(sys.argv) > 2 else DEFAULT_OUTPUT
    try:
        saved = extract_appendices(source, output)
        print(f"Output file: {saved}")
    except Exception as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
