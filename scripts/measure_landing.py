#!/usr/bin/env python3
"""Measure the landing page the way the reader experiences it, not the way the CSS reads.

Four numbers, each one a complaint the user actually made:

  gaps      vertical runs of background taller than 120px - "white ga empty unnai"
  ink       the share of a section's box that carries any ink at all; a section 900px tall with
            8% ink is a headline in a field of nothing
  contrast  every text colour against the surface it is painted on, as a WCAG ratio; body text
            under 4.5:1 and large text under 3:1 is "text not visible"
  visuals   how many sections carry a real picture - a chart, a screenshot, a product object

    python3 scripts/measure_landing.py                 # measure docs/index.html
    python3 scripts/measure_landing.py --json          # machine readable

Needs google-chrome and Pillow; both are in the workspace box.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import subprocess
import sys
import tempfile
from collections import Counter

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PAGE = os.path.join(ROOT, "docs", "index.html")
WIDTH = 1440
GAP_FLOOR = 120
INK_FLOOR = 0.06


def rgb(text: str):
    text = text.strip().lower()
    if text.startswith("#"):
        h = text[1:]
        if len(h) == 3:
            h = "".join(c * 2 for c in h)
        return tuple(int(h[i:i + 2], 16) for i in (0, 2, 4))
    found = re.match(r"rgba?\(([^)]+)\)", text)
    if found:
        parts = [p.strip() for p in found.group(1).split(",")]
        return tuple(int(float(p)) for p in parts[:3])
    named = {"white": (255, 255, 255), "black": (0, 0, 0)}
    return named.get(text)


def luminance(colour) -> float:
    def channel(value: int) -> float:
        c = value / 255
        return c / 12.92 if c <= 0.03928 else ((c + 0.055) / 1.055) ** 2.4
    r, g, b = (channel(v) for v in colour)
    return 0.2126 * r + 0.7152 * g + 0.0722 * b


def contrast(a, b) -> float:
    la, lb = luminance(a), luminance(b)
    high, low = max(la, lb), min(la, lb)
    return round((high + 0.05) / (low + 0.05), 2)


def declared_pairs(html: str) -> list[dict]:
    """Every colour a rule declares, with the surface it is declared on.

    This is a static read of the stylesheet: it finds the pairs the page states, which is what a
    reader sees as long as no other rule overrides them. The screenshot catches the rest.
    """
    variables = css_variables(html)
    pairs = []
    for block in re.findall(r"([^{}]+)\{([^{}]+)\}", html):
        selector, body = block[0].strip(), block[1]
        colour = re.search(r"(?<!background-)(?<!border-)\bcolor\s*:\s*([^;}]+)", body)
        if not colour:
            continue
        value = resolve(colour.group(1).strip(), variables)
        if "var(" in value or "inherit" in value or "currentColor" in value or not value:
            continue
        background = re.search(r"background(?:-color)?\s*:\s*([^;}]+)", body)
        bg = resolve(background.group(1).strip(), variables) if background else None
        pairs.append({"selector": selector[:60], "color": value, "background": bg})
    return pairs


def measure_contrast(html: str, page_bg) -> list[dict]:
    out = []
    for pair in declared_pairs(html):
        fg = rgb(pair["color"])
        if fg is None:
            continue
        bg = rgb(pair["background"]) if pair["background"] else page_bg
        if bg is None:
            bg = page_bg
        out.append({**pair, "ratio": contrast(fg, bg)})
    return out


def screenshot(path: str, height: int = 14000) -> str:
    target = os.path.join(tempfile.gettempdir(), "landing-shot.png")
    subprocess.run(["google-chrome", "--headless=new", "--disable-gpu", "--hide-scrollbars",
                    f"--window-size={WIDTH},{height}", f"--screenshot={target}",
                    "--virtual-time-budget=6000", "file://" + path],
                   check=True, capture_output=True)
    return target


def measure_pixels(png: str) -> dict:
    from PIL import Image
    image = Image.open(png).convert("RGB")
    width, height = image.size
    pixels = image.load()
    background = Counter(pixels[5, y] for y in range(0, height, 7)).most_common(1)[0][0]

    def ink(row: int) -> int:
        count = 0
        for x in range(0, width, 4):
            p = pixels[x, row]
            if abs(p[0] - background[0]) + abs(p[1] - background[1]) + abs(p[2] - background[2]) > 30:
                count += 1
        return count

    rows = [ink(y) > 0 for y in range(height)]
    last = max(i for i, value in enumerate(rows) if value)
    gaps, start = [], None
    for y in range(last + 1):
        if not rows[y]:
            if start is None:
                start = y
        elif start is not None:
            if y - start >= GAP_FLOOR:
                gaps.append({"y": start, "height": y - start})
            start = None
    # ink density in 300px bands, so a sparse section is named by where it sits
    bands = []
    for top in range(0, last, 300):
        bottom = min(top + 300, last)
        samples = max(1, ((bottom - top + 2) // 3) * (width // 4))
        total = sum(ink(y) for y in range(top, bottom, 3))
        bands.append({"y": top, "ink": round(total / samples, 3)})
    return {"width": width, "height": last + 1, "background": background,
            "gaps": gaps, "bands": bands}


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--json", action="store_true")
    parser.add_argument("--page", default=PAGE)
    args = parser.parse_args()

    with open(args.page, encoding="utf-8") as fh:
        html = fh.read()
    png = screenshot(args.page)
    pixels = measure_pixels(png)
    page_bg = tuple(pixels["background"])
    contrasts = measure_contrast(html, page_bg)
    failing = [c for c in contrasts if c["ratio"] < 4.5]
    sparse = [b for b in pixels["bands"] if b["ink"] < INK_FLOOR]
    images = re.findall(r"<img[^>]*>", html)
    svg_charts = len(re.findall(r"<svg", html))

    report = {
        "page": os.path.relpath(args.page, ROOT),
        "height": pixels["height"],
        "background": "#%02x%02x%02x" % page_bg,
        "gaps_over_120": pixels["gaps"],
        "sparse_bands": sparse,
        "bands": pixels["bands"],
        "contrast_pairs": len(contrasts),
        "contrast_failing": failing,
        "images": len(images),
        "images_without_alt": [i for i in images if "alt=" not in i],
        "inline_svgs": svg_charts,
    }
    if args.json:
        print(json.dumps(report, indent=2))
        return 0
    print(f"page {report['page']} at {WIDTH}px: {report['height']}px tall, background {report['background']}")
    print(f"gaps over {GAP_FLOOR}px: {len(report['gaps_over_120'])}")
    for gap in report["gaps_over_120"]:
        print(f"   y={gap['y']:5d}  {gap['height']}px of background")
    print(f"sparse bands (under {int(INK_FLOOR*100)}% ink): {len(sparse)}")
    for band in sparse[:12]:
        print(f"   y={band['y']:5d}  {int(band['ink']*100)}% ink")
    print(f"contrast: {len(contrasts)} declared pairs, {len(failing)} under 4.5:1")
    for pair in failing[:12]:
        print(f"   {pair['ratio']:>5}:1  {pair['color']} on {pair['background'] or report['background']}"
              f"  {pair['selector']}")
    print(f"images: {len(images)} ({len(report['images_without_alt'])} without alt), inline svg: {svg_charts}")
    return 0




def css_variables(html: str) -> dict:
    """Resolve the custom properties the stylesheet declares, so a rule written as var(--ink) is
    measured as the colour it actually paints."""
    out = {}
    for name, value in re.findall(r"(--[\w-]+)\s*:\s*([^;}]+)", html):
        if "var(" not in value:
            out.setdefault(name, value.strip())
    return out


def resolve(value: str, variables: dict) -> str:
    for _ in range(4):
        found = re.search(r"var\((--[\w-]+)(?:,\s*([^)]+))?\)", value)
        if not found:
            break
        value = value[:found.start()] + variables.get(found.group(1), found.group(2) or "") + value[found.end():]
    return value.strip()


if __name__ == "__main__":
    raise SystemExit(main())
