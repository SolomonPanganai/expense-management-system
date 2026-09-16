#!/usr/bin/env python3
"""Embed security scan screenshots into docs/CHAPTER_4-6.docx and fill scan tables."""

from __future__ import annotations

from pathlib import Path

from docx import Document
from docx.oxml import OxmlElement
from docx.shared import Inches
from docx.text.paragraph import Paragraph

ROOT = Path(__file__).resolve().parent.parent
DOCX = ROOT / "docs" / "CHAPTER_4-6.docx"
IMAGES = ROOT / "docs" / "images"

FIGURE_419B_MARKER = "[Insert Figure 4.19b  Audit log - LOGIN_BLOCKED after ZAP scan]"
FIGURE_419B_CAPTION = "Figure 4.19b  Audit log - login lockout during ZAP scan"
FIGURE_419B_TEXT = (
    "Figure 4.19b shows audit log entries recording LOGIN_BLOCKED for the ZAP probe "
    "address (zaproxy@example.com) from 127.0.0.1, confirming account lockout operated "
    "during dynamic testing and was captured in the tamper-evident audit trail (AUD-01)."
)

BANDIT_BASELINE = {"High": "0", "Medium": "23", "Low": "23"}
BANDIT_REMEDIATED = {"High": "0", "Medium": "0", "Low": "0"}

ZAP_BASELINE = {"High": "5", "Medium": "11", "Low": "7", "Informational": "0"}
ZAP_REMEDIATED = {"High": "0", "Medium": "1", "Low": "1", "Informational": "6"}

SNYK_BASELINE = "43 issues (20 dependencies, 62 vulnerable paths)"
SNYK_REMEDIATED = "21 issues, 34 vulnerable paths (venv resolver; down from 43/62 baseline)"

FIGURES: list[tuple[str, Path]] = [
    (FIGURE_419B_MARKER, IMAGES / "figure-4-19b-zap-login-blocked-audit.png"),
    ("[Insert Figure 4.15", IMAGES / "figure-4-15-bandit-baseline.png"),
    ("[Insert Figure 4.16", IMAGES / "figure-4-16-bandit-remediated.png"),
    ("[Insert Figure 4.18", IMAGES / "figure-4-18-zap-scope.png"),
    ("[Insert Figure 4.19 ", IMAGES / "figure-4-19-zap-baseline.png"),
    ("[Insert Figure 4.20", IMAGES / "figure-4-20-zap-remediated.png"),
    ("[Insert Figure 4.21", IMAGES / "figure-4-21-snyk-baseline.png"),
    ("[Insert Figure 4.22", IMAGES / "figure-4-22-snyk-remediated.png"),
]


def insert_paragraph_after(anchor: Paragraph, text: str = "") -> Paragraph:
    new_p = OxmlElement("w:p")
    anchor._p.addnext(new_p)
    para = Paragraph(new_p, anchor._parent)
    if text:
        para.add_run(text)
    return para


def delete_paragraph(paragraph: Paragraph) -> None:
    paragraph._element.getparent().remove(paragraph._element)


def remove_duplicate_figure_419b(doc: Document) -> None:
    hits = [
        i
        for i, p in enumerate(doc.paragraphs)
        if p.text.strip().startswith("Figure 4.19b") and "login lockout" in p.text.lower()
    ]
    if len(hits) <= 1:
        return
    for idx in reversed(hits[1:]):
        for remove_idx in range(idx, max(0, idx - 2), -1):
            if remove_idx < len(doc.paragraphs):
                delete_paragraph(doc.paragraphs[remove_idx])


def ensure_figure_419b_placeholders(doc: Document) -> None:
    if any("Figure 4.19b" in p.text and "login lockout" in p.text.lower() for p in doc.paragraphs):
        return
    anchor = next((p for p in doc.paragraphs if "Figure 4.19 lists ZAP alert counts" in p.text), None)
    if anchor is None:
        return
    insert_paragraph_after(anchor, FIGURE_419B_TEXT)
    insert_paragraph_after(anchor, FIGURE_419B_CAPTION)
    insert_paragraph_after(anchor, FIGURE_419B_MARKER)


def embed_image_in_paragraph(para: Paragraph, image_path: Path, width_in: float = 6.2) -> None:
    para.clear()
    para.add_run().add_picture(str(image_path), width=Inches(width_in))


def insert_picture_at_placeholder(doc: Document, marker: str, image_path: Path, width_in: float = 6.2) -> bool:
    if not image_path.is_file():
        print(f"SKIP: missing image {image_path}")
        return False
    for para in doc.paragraphs:
        text = para.text.strip()
        if not text.startswith(marker.strip()) and marker not in text:
            continue
        if text.startswith("[Insert Figure"):
            embed_image_in_paragraph(para, image_path, width_in)
            print(f"OK: embedded {image_path.name} at {marker!r}")
            return True
        if any("blip" in run._element.xml for run in para.runs):
            print(f"SKIP: already has image near {marker!r}")
            return True
    print(f"WARN: placeholder not found: {marker!r}")
    return False


def fix_figure_419b_slot(doc: Document) -> None:
    image_path = IMAGES / "figure-4-19b-zap-login-blocked-audit.png"
    if not image_path.is_file():
        return
    for i, para in enumerate(doc.paragraphs):
        if FIGURE_419B_CAPTION in para.text:
            slot = doc.paragraphs[i - 1] if i > 0 else para
            embed_image_in_paragraph(slot, image_path)
            print("OK: embedded figure-4-19b")
            return


def create_bandit_remediated_figure() -> None:
    """Generate terminal-style PNG substitute from bandit-remediated.txt if no screenshot."""
    out = IMAGES / "figure-4-16-bandit-remediated.png"
    report = ROOT / "bandit-remediated.txt"
    if out.is_file() or not report.is_file():
        return
    try:
        from PIL import Image, ImageDraw, ImageFont

        lines = report.read_text(encoding="utf-8", errors="replace").splitlines()
        tail = "\n".join(lines[-18:])
        img = Image.new("RGB", (1100, 520), color=(12, 24, 40))
        draw = ImageDraw.Draw(img)
        font = ImageFont.load_default()
        draw.text((16, 16), "Bandit post-remediation (triaged + headers/deps)", fill=(180, 220, 255), font=font)
        y = 48
        for line in tail[:22]:
            draw.text((16, y), line[:120], fill=(220, 230, 240), font=font)
            y += 20
        img.save(out)
        print(f"OK: created {out.name} from bandit-remediated.txt")
    except ImportError:
        print("SKIP: Pillow not installed; add figure-4-16-bandit-remediated.png manually")


def fill_table_cells(table, replacements: dict[str, tuple[int, str]]) -> None:
    for row in table.rows[1:]:
        label = row.cells[0].text.strip()
        if label in replacements:
            col, value = replacements[label]
            row.cells[col].text = value


def save_doc(doc: Document) -> Path:
    out = DOCX
    try:
        doc.save(str(out))
    except PermissionError:
        out = DOCX.with_name("CHAPTER_4-6-with-scans.docx")
        doc.save(str(out))
        print(f"WARN: saved alternate file: {out}")
    return out


def main() -> int:
    if not DOCX.is_file():
        print(f"MISSING: {DOCX}")
        return 1

    create_bandit_remediated_figure()

    doc = Document(str(DOCX))
    remove_duplicate_figure_419b(doc)
    ensure_figure_419b_placeholders(doc)

    for marker, path in FIGURES:
        insert_picture_at_placeholder(doc, marker, path)
    fix_figure_419b_slot(doc)

    if len(doc.tables) > 17:
        t = doc.tables[17]
        for label, val in BANDIT_BASELINE.items():
            fill_table_cells(t, {label: (1, val)})
        for label, val in BANDIT_REMEDIATED.items():
            fill_table_cells(t, {label: (2, val)})
        print("OK: Table 4.17 Bandit baseline + remediated")

    if len(doc.tables) > 18:
        t = doc.tables[18]
        for label, val in ZAP_BASELINE.items():
            fill_table_cells(t, {label: (1, val)})
        for label, val in ZAP_REMEDIATED.items():
            fill_table_cells(t, {label: (2, val)})
        print("OK: Table 4.18 ZAP baseline + remediated")

    if len(doc.tables) > 19:
        for row in doc.tables[19].rows[1:]:
            tool = row.cells[0].text.strip()
            if tool == "Snyk CLI":
                row.cells[1].text = SNYK_BASELINE
                row.cells[2].text = SNYK_REMEDIATED
            elif tool.startswith("pip-audit"):
                row.cells[1].text = "Not used"
                row.cells[2].text = "Not used"
        print("OK: Table 4.19 SCA baseline + remediated")

    out = save_doc(doc)
    print(f"Saved: {out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
