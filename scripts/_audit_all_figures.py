#!/usr/bin/env python3
"""Full figure/diagram audit for docs/CHAPTER_4-6.docx."""
from __future__ import annotations

import re
import sys
from pathlib import Path

from docx import Document
from docx.oxml.ns import qn
from docx.text.paragraph import Paragraph
from docx.table import Table

ROOT = Path(__file__).resolve().parent.parent
DOCX = ROOT / "docs" / "CHAPTER_4-6.docx"
IMAGES = ROOT / "docs" / "images"

# Expected image files per figure id
EXPECTED = {
    "4.1": IMAGES / "dev-machine-specs.png",
    "4.2": IMAGES / "figure-4-2-technology-stack.png",
    "4.4": IMAGES / "figure-4-4-expense-approval-flow.png",
    "4.5": IMAGES / "figure-4-5-login.png",
    "4.6": IMAGES / "figure-4-6-mfa-verify.png",
    "4.6b": IMAGES / "figure-4-6b-mfa-email.png",
    "4.7": IMAGES / "figure-4-7-audit-logs.png",
    "4.8": IMAGES / "figure-4-8-privacy-centre.png",
    "4.9": IMAGES / "figure-4-9-register-consent.png",
    "4.10": IMAGES / "figure-4-10-manage-users.png",
    "4.10a": IMAGES / "figure-4-10a-system-settings.png",
    "4.11": IMAGES / "figure-4-11-scenario-a.png",
    "4.12": IMAGES / "figure-4-12-scenario-b.png",
    "4.13": IMAGES / "figure-4-13-scenario-c.png",
    "4.14": IMAGES / "figure-4-14-manual-security-log.png",
    "4.15": IMAGES / "figure-4-15-bandit-baseline.png",
    "4.16": IMAGES / "figure-4-16-bandit-remediated.png",
    "4.18": IMAGES / "figure-4-18-zap-scope.png",
    "4.19": IMAGES / "figure-4-19-zap-baseline.png",
    "4.19b": IMAGES / "figure-4-19b-zap-login-blocked-audit.png",
    "4.20": IMAGES / "figure-4-20-zap-remediated.png",
    "4.21": IMAGES / "figure-4-21-snyk-baseline.png",
    "4.22": IMAGES / "figure-4-22-snyk-remediated.png",
    "5.1": IMAGES / "figure-5-1-k6-duration.png",
    "5.2": IMAGES / "figure-5-2-concurrency-response.png",
    "5.3": IMAGES / "figure-5-3-security-pass-rate.png",
    "5.4": IMAGES / "figure-5-4-srtm-status.png",
    "5.5": IMAGES / "figure-5-5-findings-severity.png",
    "5.6": IMAGES / "figure-5-6-poc-acceptance.png",
}


def iter_paragraphs(doc):
    for child in doc.element.body:
        if child.tag == qn("w:p"):
            yield Paragraph(child, doc)


def has_image(p: Paragraph) -> bool:
    return any(run._element.xpath(".//w:drawing") for run in p.runs)


def blocks(doc):
    for child in doc.element.body:
        if child.tag == qn("w:p"):
            yield ("p", Paragraph(child, doc))
        elif child.tag == qn("w:tbl"):
            yield ("t", Table(child, doc))


def main() -> int:
    if not DOCX.is_file():
        print(f"MISSING {DOCX}")
        return 1

    doc = Document(str(DOCX))
    bl = list(blocks(doc))

    # Map figure id -> caption index
    caption_idx: dict[str, int] = {}
    placeholders: list[str] = []
    for i, (kind, block) in enumerate(bl):
        if kind != "p":
            continue
        t = block.text.strip()
        if t.startswith("[Insert Figure"):
            placeholders.append(t)
        m = re.match(r"Figure (4\.\d+[a-z]?|5\.\d+)\s", t)
        if m:
            caption_idx[m.group(1)] = i

    print("=== FIGURE STATUS ===")
    missing_file = []
    missing_embed = []
    ok = []
    for fid in sorted(EXPECTED.keys(), key=lambda x: (x.split(".")[0], x)):
        path = EXPECTED[fid]
        file_ok = path.is_file()
        embedded = False
        if fid in caption_idx:
            idx = caption_idx[fid]
            for j in range(max(0, idx - 3), min(len(bl), idx + 4)):
                if bl[j][0] == "p" and has_image(bl[j][1]):
                    embedded = True
                    break
        status = "OK" if file_ok and embedded else "GAP"
        if not file_ok:
            missing_file.append(fid)
        elif not embedded:
            missing_embed.append(fid)
        else:
            ok.append(fid)
        print(f"  {fid}: {status}  file={file_ok}  embedded={embedded}")

    print(f"\nOK: {len(ok)}  missing file: {len(missing_file)}  missing embed: {len(missing_embed)}")
    if missing_file:
        print("  need image:", ", ".join(missing_file))
    if missing_embed:
        print("  need embed:", ", ".join(missing_embed))

    print("\n=== PLACEHOLDERS STILL IN DOC ===")
    for p in placeholders:
        print(" ", p[:100])

    return 0


if __name__ == "__main__":
    sys.stdout.reconfigure(encoding="utf-8")
    raise SystemExit(main())
