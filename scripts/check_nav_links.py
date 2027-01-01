#!/usr/bin/env python3
"""Every section link in the top bar must stay reachable at every width.

The page's argument is its measurements, and the four links that carry a reader to them -
measured, compare, limits, install - were hidden below 900px by `nav a:not(.src){display:none}`.
On a phone the only link left was github, so the page could not be navigated to the thing it is
for. Nothing failed: the rule was deliberate when the header was crowded, and no check asked
whether the links a reader needs were still there.

    python3 scripts/check_nav_links.py

Two assertions, both readable off the source: no stylesheet rule may hide a top-bar nav link, and
the bar must carry the five section links plus the source link. A browser is not needed, which is
the point - this runs in CI where no headless chrome exists.
"""

from __future__ import annotations

import glob
import os
import re
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
REQUIRED = ("use now", "measured", "compare", "limits", "install")
HIDES_A_NAV_LINK = re.compile(r"nav\s+a[^{}]*\{[^}]*display\s*:\s*none", re.I)


def main() -> int:
    pages = sorted(glob.glob(os.path.join(ROOT, "docs", "*.html")))
    checked = 0
    problems = []
    for page in pages:
        with open(page, encoding="utf-8", errors="replace") as fh:
            text = fh.read()
        if 'class="topbar"' not in text:
            continue
        checked += 1
        for match in HIDES_A_NAV_LINK.finditer(text):
            line = text[:match.start()].count("\n") + 1
            problems.append("%s:%d hides a top-bar nav link (%s)"
                            % (os.path.relpath(page, ROOT), line, match.group(0)[:60]))
        # The landing page carries the section links; the console and the facts page have their
        # own bars, and the rule that matters for them is the same one: nothing may hide a link.
        if os.path.basename(page) != "index.html":
            continue
        bar = text[text.index('class="topbar"'):]
        bar = bar[:bar.index("</nav>")] if "</nav>" in bar else bar[:4000]
        for label in REQUIRED:
            if ">%s<" % label not in bar:
                problems.append("%s: the top bar has no %r link" % (os.path.relpath(page, ROOT), label))
    if problems:
        for problem in problems:
            print("FAIL %s" % problem, file=sys.stderr)
        print("%d problem(s) across %d page(s)" % (len(problems), checked), file=sys.stderr)
        return 1
    print("nav links reachable: %d page(s) checked for a hiding rule, %d required link(s) present "
          "on the landing page" % (checked, len(REQUIRED)))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
