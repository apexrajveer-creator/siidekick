"""Build the submission PDFs from the Markdown sources in docs/ (A4, 11pt) with headless Edge or Chrome.

    uv run --with markdown python scripts/build_pdfs.py
"""

from __future__ import annotations

import pathlib
import shutil
import subprocess
import sys

import markdown

ROOT = pathlib.Path(__file__).resolve().parent.parent
DOCS = ROOT / "docs"
JOBS = [
    ("PROPOSAL.md", "Siidekick-Technical-Proposal.pdf", True),
    ("EVALUATION.md", "Siidekick-Security-Evaluation.pdf", False),
    ("SUPPLEMENTARY.md", "Siidekick-Supplementary-Index.pdf", False),
]
CSS = """
@page { size: A4; margin: 15mm 15mm 14mm 15mm; }
body { font-family: 'Segoe UI', Arial, sans-serif; font-size: 11pt; line-height: 1.32; color: #14161c; }
h1 { font-size: 19pt; margin: 0 0 4pt; color: #0b1020; border-bottom: 2.5pt solid #ff9933; padding-bottom: 3pt; }
h2 { font-size: 13pt; margin: 10pt 0 3pt; color: #0b1020; }
p, li { margin: 3pt 0; }
ul, ol { margin: 2pt 0; padding-left: 16pt; }
table { border-collapse: collapse; width: 100%; margin: 5pt 0; font-size: 11pt; }
th, td { border: 0.6pt solid #b9bfcc; padding: 2.5pt 5pt; text-align: left; vertical-align: top; }
th { background: #eef1f6; }
code { font-family: Consolas, monospace; font-size: 10.5pt; background: #f2f3f6; padding: 0 2pt; }
pre { background: #f2f3f6; padding: 5pt 7pt; font-size: 10.5pt; white-space: pre-wrap; }
pre code { background: none; padding: 0; }
figure { margin: 6pt 0; text-align: center; page-break-inside: avoid; }
figure img { width: 100%; }
figcaption { font-size: 11pt; color: #444; }
"""


def browser() -> str:
    for cand in (
        r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe",
        r"C:\Program Files\Microsoft\Edge\Application\msedge.exe",
        r"C:\Program Files\Google\Chrome\Application\chrome.exe",
    ):
        if pathlib.Path(cand).exists():
            return cand
    for name in ("msedge", "google-chrome", "chromium", "chrome"):
        if found := shutil.which(name):
            return found
    sys.exit("need Edge or Chrome for headless PDF printing")


def build(src: str, out: str, with_diagram: bool) -> None:
    body = markdown.markdown((DOCS / src).read_text(encoding="utf-8"), extensions=["tables", "fenced_code"])
    if with_diagram:
        fig = (
            '<figure><img src="architecture.svg"><figcaption>Figure 1. Siidekick architecture: identity, '
            "decide, inspect and the signed audit chain between the agents and the Acme tool server.</figcaption>"
            "</figure>"
        )
        body = body.replace("<h2>5.", fig + "<h2>5.", 1)
    html = DOCS / f".{src}.html"
    html.write_text(f"<!DOCTYPE html><html><head><meta charset='utf-8'><style>{CSS}</style></head>"
                    f"<body>{body}</body></html>", encoding="utf-8")
    subprocess.run([browser(), "--headless=new", "--disable-gpu", "--no-pdf-header-footer",
                    f"--print-to-pdf={DOCS / out}", html.as_uri()], check=True, capture_output=True)
    html.unlink()
    pages = (DOCS / out).read_bytes().count(b"/Type /Page") - (DOCS / out).read_bytes().count(b"/Type /Pages")
    print(f"{out}: {pages} pages")


if __name__ == "__main__":
    for job in JOBS:
        build(*job)
