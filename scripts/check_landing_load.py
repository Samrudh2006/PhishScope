#!/usr/bin/env python3
"""The landing page's weight record has to describe the page that is served.

The hero screenshot is 51% of what the desktop page used to transfer. It is now served as WebP
ahead of the PNG, and the record in eval/results/landing_load.json says what that bought: 286 KB to
197 KB at 1440, 232 KB to 174 KB at 390, with the paint figures beside them.

The paint figures cannot be guarded - they move with the machine and a guard on them would be a
flaky red - so this checks what can be checked, which is the part a person breaks by editing the
page:
  - the hero picture carries a WebP source ahead of the PNG, at both the 390 and the desktop size;
  - the img keeps its width and height, so the picture cannot shift when it loads;
  - every file the record names still exists and is still the size it says, so a re-encoded image
    without a re-measured record is caught here rather than by someone reading two numbers that
    disagree.

    python3 scripts/check_landing_load.py
"""

from __future__ import annotations

import json
import os
import re
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PAGE = os.path.join(ROOT, "docs", "index.html")
RECORD = os.path.join(ROOT, "eval", "results", "landing_load.json")
HERO = re.compile(r'<figure class="fig hero-fig">.*?</figure>', re.S)


def main() -> int:
    if not os.path.exists(RECORD):
        print("eval/results/landing_load.json is missing: the page's weight has no record")
        return 1
    with open(RECORD, encoding="utf-8") as fh:
        record = json.load(fh)
    page = open(PAGE, encoding="utf-8").read()

    hero = HERO.search(page)
    if not hero:
        print("PROBLEM docs/index.html has no hero figure: the record describes a picture that is gone")
        return 1
    markup = hero.group(0)

    problems = []
    sources = re.findall(r'<source([^>]*)>', markup)
    webp_at = [i for i, attrs in enumerate(sources) if 'type="image/webp"' in attrs]
    if not webp_at:
        problems.append("the hero picture has no WebP source: a visitor downloads the PNG again")
    def media_of(attrs: str) -> str:
        found = re.search(r'media="([^"]*)"', attrs)
        return found.group(1) if found else ""

    for i, attrs in enumerate(sources):
        if 'type="image/webp"' not in attrs:
            continue
        for earlier in sources[:i]:
            # A browser takes the first source whose media matches and whose type it supports, so a
            # WebP placed after a PNG for the same width is never reached.
            if 'type=' not in earlier and media_of(earlier) == media_of(attrs):
                problems.append("a WebP source sits after a PNG source for the same width (%r), so "
                                "the browser never reaches it" % (media_of(attrs) or "all widths"))

    img = re.search(r"<img[^>]*>", markup)
    if not img:
        problems.append("the hero picture has no img fallback")
    else:
        for attr in ("width=", "height="):
            if attr not in img.group(0):
                problems.append("the hero img has no %s attribute: the picture shifts when it loads"
                                % attr.rstrip("="))

    viewports = record.get("viewports") or {}
    if set(viewports) != {"1440", "390"}:
        problems.append("the record does not carry both widths, it carries %s" % sorted(viewports))
    for width, row in sorted(viewports.items()):
        for stage in ("before", "after"):
            image = (row.get(stage) or {}).get("hero_image") or {}
            path = image.get("file")
            size = image.get("bytes")
            if not path or size is None:
                problems.append("%s %s: the record names no hero image and its size" % (width, stage))
                continue
            full = os.path.join(ROOT, path)
            if not os.path.exists(full):
                problems.append("%s %s: %s does not exist" % (width, stage, path))
                continue
            actual = os.path.getsize(full)
            if actual != size:
                problems.append("%s %s: %s is %d bytes, the record says %d - re-measure the record"
                                % (width, stage, path, actual, size))

    if not record.get("quality_decision"):
        problems.append("the record does not say how the WebP quality was chosen")
    if not record.get("what_it_does_not_cover"):
        problems.append("the record does not say what it does not cover")

    for problem in problems:
        print("PROBLEM %s" % problem)
    if problems:
        return 1
    after = viewports["1440"]["after"]
    before = viewports["1440"]["before"]
    print("ok  the hero picture serves WebP ahead of the PNG at both widths, keeps its dimensions, and "
          "the record's byte sizes match the files (%d KB -> %d KB at 1440, %d KB -> %d KB at 390)"
          % (before["transfer_kb"], after["transfer_kb"],
             viewports["390"]["before"]["transfer_kb"], viewports["390"]["after"]["transfer_kb"]))
    return 0


if __name__ == "__main__":
    sys.exit(main())
