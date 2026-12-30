#!/usr/bin/env python3
"""Fail when a generated page is truncated, or when a writer is not atomic.

A page written with open(path, "w") is truncated the moment it is opened. A run killed between
that and the last write leaves a prefix of the new text - a page that still draws its header and
has lost its footer and its console script. That is worse than an empty file: it renders, it
carries numbers, and nothing says the tail is missing.

Two checks, because either alone is a false comfort:

  complete   every generated page ends with the terminator its format requires and is above a
             size floor, so a 40 KB page that lost its tail fails while a genuinely small page
             passes. The floor is set well below the current size and is not a target.
  atomic     every script that writes one of those pages imports phishscope.atomic_io, which
             writes beside the target and moves it into place. A completeness check on a file
             written in place only tells you that this run got to the end.

    python3 scripts/check_page_complete.py
"""

from __future__ import annotations

import os
import re
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

# path -> (terminator, floor in bytes). Floors are roughly half the committed size: a page that
# loses its tail loses far more than half, and a page that is legitimately small stays under its
# own floor without being argued about.
PAGES = {
    "docs/index.html": ("</html>\n", 15000),
    "docs/console.html": ("</html>\n", 7000),
    "docs/facts.html": ("</html>\n", 9000),
    "docs/llms.txt": ("\n", 3000),
    "docs/EXTERNAL.md": ("\n", 9000),
    "docs/ATTACK-MATRIX.md": ("\n", 1500),
    "docs/FALSE-POSITIVES.md": ("\n", 800),
    "docs/img/PhishScope-header.svg": ("</svg>", 900),  # the SVG writer emits no trailing newline
}

# The writers that produce those pages. A new writer for a listed page has to appear here, and
# a listed writer that stops writing has to leave - the same self-liquidating rule the rest of
# the gate uses.
WRITERS = {
    "scripts/build_facts.py": ["docs/facts.html", "docs/llms.txt"],
    "scripts/build_flag_fps.py": ["docs/FALSE-POSITIVES.md"],
    "scripts/build_attack_matrix.py": ["docs/ATTACK-MATRIX.md"],
    "scripts/build_header_svg.py": ["docs/img/PhishScope-header.svg"],
    "scripts/render_external_table.py": ["docs/EXTERNAL.md"],
    "scripts/render_relay_table.py": ["docs/EXTERNAL.md"],
}

PLAIN_WRITE = re.compile(r'open\([^)]*,\s*"w"')


def page_problems(data: bytes, relative: str, terminator: str, floor: int) -> list[str]:
    """What is wrong with this page's bytes, if anything. Pure, so a test can feed it a
    truncated copy of the real page rather than an invented string."""
    if len(data) < floor:
        return ["%s is %d bytes, under its %d floor: a truncated page"
                % (relative, len(data), floor)]
    text = data.decode("utf-8", "replace")
    if not text.endswith(terminator):
        tail = text[-60:].replace("\n", "\\n")
        return ["%s does not end with %r, it ends with %r: the tail is missing"
                % (relative, terminator, tail)]
    return []


def main() -> int:
    problems = []
    for relative, (terminator, floor) in PAGES.items():
        path = os.path.join(ROOT, relative)
        if not os.path.exists(path):
            problems.append("%s does not exist" % relative)
            continue
        problems.extend(page_problems(open(path, "rb").read(), relative, terminator, floor))

    checked_writers = 0
    for relative, pages in WRITERS.items():
        path = os.path.join(ROOT, relative)
        if not os.path.exists(path):
            problems.append("%s is listed as a page writer and does not exist" % relative)
            continue
        checked_writers += 1
        source = open(path, encoding="utf-8").read()
        if "from phishscope.atomic_io import" not in source:
            problems.append("%s writes %s without phishscope.atomic_io: a killed run leaves a "
                            "prefix of the new page" % (relative, ", ".join(pages)))
        for match in PLAIN_WRITE.finditer(source):
            line = source[:match.start()].count("\n") + 1
            problems.append("%s:%d opens a file for writing in place" % (relative, line))

    print("pages: %d checked for a terminator and a size floor; %d writer(s) checked for an "
          "atomic write" % (len(PAGES), checked_writers))
    if problems:
        for item in problems:
            print("  " + item)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
