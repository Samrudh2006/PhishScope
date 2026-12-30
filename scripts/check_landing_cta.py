#!/usr/bin/env python3
"""The landing page's main button has to run something.

A click auditor swept fifteen projects in a real browser and found the most prominent
control on this page, "Use now", pointing at "#tool": a scroll to a description section on
the page the visitor was already reading. Two clicks and twenty seconds produced no run.
The console was reachable only from the footer.

His standard is one click from the landing page to a real result. This checks the link, not
the claim: a call-to-action whose words promise a run must point at a page that starts one
(a console URL carrying run=1 or sample), and never at a bare fragment on the same page.

    python3 scripts/check_landing_cta.py
"""

from __future__ import annotations

import argparse
import glob
import os
import re
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

# The words a visitor reads as "this will do something".
CTA_WORDS = re.compile(r"use now|try it|try now|run it|scan a message|open the console", re.I)
ANCHOR = re.compile(r'<a\b[^>]*href="([^"]*)"[^>]*>(.*?)</a>', re.I | re.S)


def main(argv=None) -> int:
    parser = argparse.ArgumentParser()
    # --repo lets a failure case plant a page whose call to action runs nothing in a throwaway
    # site, rather than adding that page to the site this repository publishes.
    parser.add_argument("--repo", default=ROOT)
    args = parser.parse_args(argv)
    docs = os.path.join(args.repo, "docs")
    problems = []
    checked = 0
    for page in sorted(glob.glob(os.path.join(docs, "*.html"))):
        html = open(page, encoding="utf-8").read()
        for href, inner in ANCHOR.findall(html):
            text = re.sub(r"<[^>]+>", "", inner).strip()
            if not CTA_WORDS.search(text):
                continue
            checked += 1
            name = os.path.basename(page)
            if href.startswith("#"):
                problems.append(f"{name}: '{text}' points at {href!r}, which scrolls the same "
                                f"page and runs nothing")
            elif "console.html" in href and not re.search(r"(run=1|sample)", href):
                problems.append(f"{name}: '{text}' points at {href!r}, which opens the console "
                                f"without starting a run; use console.html?run=1")
    if not checked:
        problems.append("no call-to-action found at all: the scan is blind")
    if problems:
        for problem in problems:
            print(f"FAIL {problem}", file=sys.stderr)
        return 1
    print(f"ok  {checked} call-to-action link(s) start a run rather than scrolling the page")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
