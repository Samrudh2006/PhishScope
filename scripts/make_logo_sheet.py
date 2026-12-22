"""Draw the three logo directions as SVG, render them small, and build the sheet.

    python3 scripts/make_logo_sheet.py

Outputs docs/img/logo-{a,b,c}.svg (vector, 64x64 grid), rendered PNGs at
96/32/16 px, and docs/img/logo-directions.png comparing them on the paper
background the console uses.
"""

from __future__ import annotations

import os
import subprocess

from PIL import Image, ImageDraw, ImageFont

PAPER = "#fbfaf7"
INK = "#101b2d"
INK_3 = "#5b6a80"
NAVY = "#14243d"
RED = "#b42318"
AMBER = "#b25e09"
LINE = "#d9d5cb"

OUT = "docs/img"

# ---------------------------------------------------------------- marks
# Each mark is drawn on a 64x64 grid with thick, low-detail shapes so it
# survives 16 px. Colours come from the console palette.

MARKS = {
    "a": {
        "name": "A - Scope ring",
        "reason": "A reticle ring with a red centre reads as 'under inspection' and stays a clean O at 16 px.",
        "svg": f'''<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 64" width="64" height="64">
  <rect width="64" height="64" rx="12" fill="{PAPER}"/>
  <circle cx="32" cy="32" r="20" fill="none" stroke="{NAVY}" stroke-width="9"/>
  <path d="M44 44 L54 54" stroke="{NAVY}" stroke-width="9" stroke-linecap="round"/>
  <circle cx="32" cy="32" r="7" fill="{RED}"/>
</svg>''',
    },
    "b": {
        "name": "B - Verdict stamp",
        "reason": "A rotated block with a paper cut-out mirrors the verdict stamp in the UI and holds up as a solid blob.",
        "svg": f'''<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 64" width="64" height="64">
  <rect width="64" height="64" rx="12" fill="{PAPER}"/>
  <rect x="14" y="14" width="36" height="36" rx="4" transform="rotate(-12 32 32)" fill="{NAVY}"/>
  <rect x="25" y="25" width="14" height="14" rx="2" transform="rotate(-12 32 32)" fill="{PAPER}"/>
  <circle cx="46" cy="18" r="6" fill="{RED}"/>
</svg>''',
    },
    "c": {
        "name": "C - Inbox fold",
        "reason": "An envelope flap over a solid base says 'mail' without a cliche, and the amber dot marks the flagged item.",
        "svg": f'''<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 64" width="64" height="64">
  <rect width="64" height="64" rx="12" fill="{PAPER}"/>
  <path d="M12 26 L32 14 L52 26 L32 38 Z" fill="{NAVY}"/>
  <rect x="12" y="34" width="40" height="16" rx="4" fill="{NAVY}"/>
  <circle cx="46" cy="42" r="6" fill="{AMBER}"/>
</svg>''',
    },
}


def write_svgs() -> None:
    os.makedirs(OUT, exist_ok=True)
    for key, mark in MARKS.items():
        path = os.path.join(OUT, f"logo-{key}.svg")
        with open(path, "w", encoding="utf-8") as fh:
            fh.write(mark["svg"])
        for size in (96, 32, 16):
            png = os.path.join(OUT, f"logo-{key}-{size}.png")
            subprocess.run(["convert", "-background", "none", "-density", "384",
                            path, "-resize", f"{size}x{size}", png], check=True)


def build_sheet() -> None:
    width, row_h = 1180, 150
    height = 150 + row_h * len(MARKS) + 40
    sheet = Image.new("RGB", (width, height), PAPER)
    draw = ImageDraw.Draw(sheet)
    try:
        title_font = ImageFont.truetype("/usr/share/fonts/truetype/dejavu/DejaVuSans-Bold.ttf", 30)
        body_font = ImageFont.truetype("/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf", 19)
        small_font = ImageFont.truetype("/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf", 15)
    except OSError:
        title_font = body_font = small_font = ImageFont.load_default()

    draw.text((40, 36), "PhishScope - three mark directions", font=title_font, fill=INK)
    draw.text((40, 78), "Same palette as the console: paper white, ink navy, verdict red, alert amber.",
              font=small_font, fill=INK_3)
    draw.line([(40, 116), (width - 40, 116)], fill=LINE, width=1)

    y = 150
    for key, mark in MARKS.items():
        big = Image.open(os.path.join(OUT, f"logo-{key}-96.png")).convert("RGBA")
        mid = Image.open(os.path.join(OUT, f"logo-{key}-32.png")).convert("RGBA")
        small = Image.open(os.path.join(OUT, f"logo-{key}-16.png")).convert("RGBA")
        sheet.paste(big, (44, y), big)
        sheet.paste(mid, (196, y + 32), mid)
        sheet.paste(small, (252, y + 40), small)
        draw.text((300, y + 6), mark["name"], font=body_font, fill=INK)
        # wrap the rationale
        words, line, lines = mark["reason"].split(), "", []
        for word in words:
            candidate = f"{line} {word}".strip()
            if draw.textlength(candidate, font=small_font) > 820:
                lines.append(line)
                line = word
            else:
                line = candidate
        lines.append(line)
        for i, text in enumerate(lines):
            draw.text((300, y + 38 + i * 24), text, font=small_font, fill=INK_3)
        draw.text((196, y + 66), "32 px", font=small_font, fill=INK_3)
        draw.text((252, y + 66), "16 px", font=small_font, fill=INK_3)
        draw.line([(40, y + row_h - 22), (width - 40, y + row_h - 22)], fill=LINE, width=1)
        y += row_h

    sheet.save(os.path.join(OUT, "logo-directions.png"))
    print("sheet written:", os.path.join(OUT, "logo-directions.png"))


if __name__ == "__main__":
    write_svgs()
    build_sheet()
