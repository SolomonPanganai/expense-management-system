#!/usr/bin/env python3
"""Rebuild capstone appendices B–H with clear layout and code snippets."""

from __future__ import annotations

import copy
import sys
from pathlib import Path

from docx import Document
from docx.oxml import OxmlElement
from docx.oxml.ns import qn

from appendix_builder import rebuild_appendices_b_through_h

ROOT = Path(__file__).resolve().parent.parent
DOCS = ROOT / "docs"
DEFAULT_INPUT = DOCS / "Solomon_Mupona_R223993C_Capstone_Fixed_patched_enriched_v2.docx"
DEFAULT_OUTPUT = DOCS / "Solomon_Mupona_R223993C_Capstone_Fixed_patched_enriched_v2.docx"

CHAPTER_CROSSREF_REPLACEMENTS = [
    (
        "See docs/SECURITY_SCAN_SCREENSHOTS.md for capture steps.",
        "Table 4.17 summarises the results; the full Bandit procedure and raw terminal output "
        "are provided in Appendix B (Figures B.1–B.2, Listings B.1–B.2).",
    ),
    (
        "Dynamic testing followed Appendix C (OWASP ZAP Guide). Figures 4.19 and 4.20 pair baseline and post-remediation alert overviews.",
        "Dynamic testing followed the procedure in Appendix C. Table 4.18 summarises alert counts; "
        "Figures 4.18–4.20 in Chapter 4 highlight key outcomes, with the complete DAST guide, "
        "command listings, and screenshots in Appendix C (Figures C.1–C.4, Listings C.1–C.2).",
    ),
    (
        "Software composition analysis combined Snyk CLI (Appendix D) with pip-audit against requirements.txt. Figures 4.21 and 4.22 document baseline and post-remediation dependency scans.",
        "Software composition analysis combined Snyk CLI with pip-audit against requirements.txt "
        "(Appendix D). Table 4.19 summarises dependency findings; Figures 4.21–4.22 in Chapter 4 "
        "illustrate the scans, with full SCA command listings and evidence in Appendix D "
        "(Figures D.1–D.2, Listings D.1–D.2).",
    ),
    (
        "Bandit static analysis was executed following Appendix B. Two screenshots are included per scan cycle: a baseline run with findings (Figure 4.15) and a post-remediation run with low or zero actionable issues (Figure 4.16).",
        "Bandit static analysis was executed following Appendix B. Chapter 4 presents summary figures "
        "(Figures 4.15–4.16) alongside Table 4.17; Appendix B contains the SAST procedure, "
        "configuration listings, and scan evidence (Figures B.1–B.2).",
    ),
    (
        "The researcher exercised each implemented role using seeded test accounts (docs/README.md) and recorded outcomes against the checklist in Appendix F.",
        "The researcher exercised each implemented role using seeded test accounts (Appendix H, Table H.1) "
        "and recorded outcomes against the checklist in Appendix F.",
    ),
    (
        "The following appendices provide supporting evidence for implementation, validation, and evaluation. Full documents are stored in the project docs/ folder where indicated.",
        "The following appendices provide self-contained supporting evidence. Scan procedures, code listings, "
        "screenshots, checklists, and configuration guides are embedded in Appendices B–H for assessment "
        "without access to the application repository.",
    ),
    (
        "Structured role-based manual testing protocol (docs/POC_EVALUATION_CHECKLIST.md)",
        "Structured role-based manual testing protocol (Appendix F, Tables F.1–F.3)",
    ),
    (
        "docs/PASSWORD_RETENTION.md; Figure 4.10a",
        "Figure 4.10a; Appendix A",
    ),
    (
        "Completed manual test log: Figure 4.14. Full checklist: docs/POC_EVALUATION_CHECKLIST.md.",
        "Completed manual test log: Figure 4.14 (Chapter 4) and Figure F.1 (Appendix F).",
    ),
]


def replace_in_paragraph(paragraph, old: str, new: str) -> bool:
    if old not in paragraph.text:
        return False
    paragraph.text = paragraph.text.replace(old, new)
    return True


def replace_all(doc: Document, pairs: list[tuple[str, str]]) -> int:
    count = 0
    for paragraph in doc.paragraphs:
        for old, new in pairs:
            if replace_in_paragraph(paragraph, old, new):
                count += 1
    for table in doc.tables:
        for row in table.rows:
            for cell in row.cells:
                for paragraph in cell.paragraphs:
                    for old, new in pairs:
                        if replace_in_paragraph(paragraph, old, new):
                            count += 1
    return count


def ensure_section_properties(doc: Document) -> None:
    """Re-attach w:sectPr if body edits removed section definitions."""
    body = doc.element.body
    if list(body.iter(qn("w:sectPr"))):
        return
    body.append(OxmlElement("w:sectPr"))


def remove_appendices_from_b(doc: Document) -> bool:
    body = doc.element.body
    sect_pr = None
    for child in body:
        if child.tag == qn("w:sectPr"):
            sect_pr = copy.deepcopy(child)

    cut = None
    for child in body:
        if child.tag != qn("w:p"):
            continue
        text = "".join(t.text or "" for t in child.iter(qn("w:t"))).strip()
        if text.startswith("Appendix B:"):
            cut = child
            break
    if cut is None:
        return False

    removing = False
    for child in list(body):
        if child is cut:
            removing = True
        if removing and child.tag != qn("w:sectPr"):
            body.remove(child)

    if sect_pr is not None:
        body.append(sect_pr)
    else:
        ensure_section_properties(doc)
    return True


def update_appendix_index_table(doc: Document) -> None:
    replacements = {
        "Bandit SAST guide / scan report": "Bandit SAST — Listings B.1–B.2, Table B.1, Figures B.1–B.2",
        "Bandit SAST guide, Table 4.17 cross-ref, Figures B.1–B.2": "Bandit SAST — Listings B.1–B.2, Table B.1, Figures B.1–B.2",
        "OWASP ZAP DAST guide / scan report": "OWASP ZAP DAST — Listings C.1–C.2, Table C.1, Figures C.1–C.4",
        "OWASP ZAP DAST guide, Table 4.18 cross-ref, Figures C.1–C.4": "OWASP ZAP DAST — Listings C.1–C.2, Table C.1, Figures C.1–C.4",
        "Snyk CLI and pip-audit SCA guide": "Snyk SCA — Listings D.1–D.2, Table D.1, Figures D.1–D.2",
        "Snyk CLI SCA guide, Table 4.19 cross-ref, Figures D.1–D.2": "Snyk SCA — Listings D.1–D.2, Table D.1, Figures D.1–D.2",
        "PoC evaluation checklist and manual test log": "Manual tests — Tables F.1–F.3, Figure F.1",
        "Manual security protocol, role walkthrough, Figure F.1": "Manual tests — Tables F.1–F.3, Figure F.1",
        "Installation and configuration guide": "Setup guide — Listings H.1–H.3, Table H.1",
        "Local setup, Docker, test accounts (§H.1–H.4)": "Setup guide — Listings H.1–H.3, Table H.1",
        "Automated Security Test Suite (optional)": "Optional tests — Table E.1, Listing E.1",
        "Python regression helpers (tests/security_controls_test.py, tests/workflow_test.py)": "Optional tests — Table E.1, Listing E.1",
    }
    for table in doc.tables:
        for row in table.rows:
            for cell in row.cells:
                text = cell.text.strip()
                for old, new in replacements.items():
                    if old.lower() in text.lower():
                        cell.text = new


def main() -> Path | None:
    src = Path(sys.argv[1]) if len(sys.argv) > 1 else DEFAULT_INPUT
    out = Path(sys.argv[2]) if len(sys.argv) > 2 else DEFAULT_OUTPUT

    if not src.is_file():
        print(f"Missing: {src}", file=sys.stderr)
        return None

    doc = Document(str(src))
    n = replace_all(doc, CHAPTER_CROSSREF_REPLACEMENTS)
    print(f"Chapter cross-reference fixes: {n}")

    if remove_appendices_from_b(doc):
        print("Removed previous Appendices B–H.")
    else:
        print("No existing Appendix B; appending after Appendix A.")

    ensure_section_properties(doc)
    rebuild_appendices_b_through_h(doc)
    update_appendix_index_table(doc)

    try:
        doc.save(str(out))
        print(f"Saved: {out}")
    except PermissionError:
        alt = out.with_name(out.stem + "_v2.docx")
        doc.save(str(alt))
        print(f"File locked; saved: {alt}")
        out = alt
    return out


if __name__ == "__main__":
    saved = main()
    if saved:
        raise SystemExit(0)
    raise SystemExit(1)
