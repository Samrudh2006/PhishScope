"""The landing page's pictures and its visibility rule, checked without a browser.

The user's complaints were "only one section has an image", "text not visible" and "a lot of
empty white space". Two of those have a static answer: every section must carry a visual, and no
content may start hidden and wait for a scroll event to appear. The third - empty space - is a
rendered measurement and lives in scripts/measure_landing.py.
"""

from __future__ import annotations

import os
import re

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PAGE = os.path.join(ROOT, "docs", "index.html")


def page() -> str:
    with open(PAGE, encoding="utf-8") as fh:
        return fh.read()


def sections(html: str) -> list[tuple[str, str]]:
    return [(m.group(1), m.group(2)) for m in
            re.finditer(r'<section id="([^"]+)"(.*?)</section>', html, re.S)]


def test_every_section_carries_a_visual():
    missing = [name for name, body in sections(page())
               if not re.search(r"<img|<svg|<canvas|<figure", body)]
    assert not missing, f"sections with no picture: {missing}"


def test_every_image_has_alt_text_and_exists():
    html = page()
    images = re.findall(r'<img[^>]*src="\./([^"]+)"[^>]*>', html)
    assert images, "the page carries no images at all"
    for tag in re.findall(r"<img[^>]*>", html):
        assert "alt=" in tag and 'alt=""' not in tag, f"image without alt text: {tag[:90]}"
    for relative in images:
        assert os.path.exists(os.path.join(ROOT, "docs", relative)), relative


def test_no_content_starts_hidden():
    """A reveal that depends on a scroll event leaves the page blank for a full-height screenshot
    and for a reader who loads fast. The rule is content visible by default."""
    html = page()
    assert not re.search(r"opacity\s*:\s*0(?:[;.}\s]|$)", html), \
        "a rule starts something at opacity 0"
    assert "visibility:hidden" not in html.replace(" ", "")
    # the reveal may only add a transform; it must not be the thing that makes text appear
    for rule in re.findall(r"\.mo[^{]*\{([^}]*)\}", html):
        assert "opacity:0" not in rule.replace(" ", ""), rule
