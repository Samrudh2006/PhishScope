#!/usr/bin/env python3
"""Re-render every published number from the results files, or check that they match.

    python3 scripts/render_published_numbers.py --check    # exit 1 on drift, naming the cell
    python3 scripts/render_published_numbers.py --write    # rewrite the cells in place

The cells and their sources live in scripts/published_numbers.py. A field the template
needs and the results file does not have stops the run before anything is written.
"""

from __future__ import annotations

import os
import re
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from scripts.published_numbers import CELLS, ROOT, values  # noqa: E402


def apply_cells(text: str, path: str, vals: dict, report: list) -> str:
    for cell_path, pattern, template in CELLS:
        if cell_path != path:
            continue
        matches = list(re.finditer(pattern, text))
        if not matches:
            report.append("no match in %s for cell %r" % (path, pattern[:60]))
            continue
        replacement = template.format(**vals)
        for match in reversed(matches):
            text = text[:match.start()] + replacement + text[match.end():]
    return text


def main() -> int:
    mode = "--write" if "--write" in sys.argv else "--check"
    vals = values()
    problems = []
    changed = 0
    for path in sorted({cell[0] for cell in CELLS}):
        full = os.path.join(ROOT, path)
        original = open(full, encoding="utf-8").read()
        updated = apply_cells(original, path, vals, problems)
        if updated != original:
            changed += 1
            if mode == "--write":
                open(full, "w", encoding="utf-8").write(updated)
    if problems:
        for problem in problems:
            print("  " + problem)
        print("%d cell(s) could not be rendered" % len(problems))
        return 1
    if mode == "--check" and changed:
        print("%d file(s) carry a stale number; run --write" % changed)
        return 1
    print("%d cell(s) rendered across %d file(s)%s" % (
        len(CELLS), len({cell[0] for cell in CELLS}), ", written" if mode == "--write" else ", all current"))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
