#!/usr/bin/env python3
"""One-off audit: scan figures/tables in CHAPTER_4-6.docx."""
from docx import Document
from docx.oxml.ns import qn
from docx.text.paragraph import Paragraph
from docx.table import Table


def iter_blocks(doc):
    for child in doc.element.body:
        if child.tag == qn("w:p"):
            yield Paragraph(child, doc)
        elif child.tag == qn("w:tbl"):
            yield Table(child, doc)


def has_image(p):
    for run in p.runs:
        if run._element.xpath(".//w:drawing"):
            return True
    return False


def main():
    doc = Document("docs/CHAPTER_4-6.docx")
    targets = ["4.15", "4.16", "4.18", "4.19", "4.19b", "4.20", "4.21", "4.22"]
    blocks = list(iter_blocks(doc))

    print("=== FIGURE EMBED STATUS ===")
    for t in targets:
        caption_idx = None
        for i, block in enumerate(blocks):
            if not isinstance(block, Paragraph):
                continue
            text = block.text.strip()
            if text.startswith(f"Figure {t}"):
                caption_idx = i
                break
        if caption_idx is None:
            print(f"{t}: NO CAPTION")
            continue
        img_near = False
        for j in range(max(0, caption_idx - 3), min(len(blocks), caption_idx + 4)):
            if isinstance(blocks[j], Paragraph) and has_image(blocks[j]):
                img_near = True
        cap = blocks[caption_idx].text.strip()[:80]
        ph = "[Insert Figure" in cap
        status = "OK" if img_near and not ph else ("MISSING IMAGE" if not img_near else "PLACEHOLDER")
        print(f"{t}: {status} — {cap}")

    print("\n=== REMAINING [Insert Figure 4.x] ===")
    for p in doc.paragraphs:
        if "[Insert Figure 4." in p.text:
            print(p.text[:110])

    print("\n=== FILL PLACEHOLDERS IN SCAN TABLES ===")
    for i in (17, 18, 19):
        if i >= len(doc.tables):
            continue
        t = doc.tables[i]
        for row in t.rows[1:]:
            cells = [c.text.strip() for c in row.cells]
            fills = [c for c in cells if "[Fill]" in c or c == ""]
            if fills:
                print(f"Table {i} row {cells[0]}: {cells}")


if __name__ == "__main__":
    main()
