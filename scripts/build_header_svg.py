#!/usr/bin/env python3
"""Draw the README header's numbers from results/figures.json.

The header is the first thing anyone sees on the repository page, and its numbers are drawn as
text inside an SVG, so no page guard reads them and no token sweep sees them. It shipped for
months saying "0.961 precision on 5,116 messages" and a cross-corpus figure no result file has
ever owned. check_header_svg.py now reads the drawn numbers and compares them with
results/figures.json - but that check can only tell you the image is wrong. This writes the
right ones, so a refit does not end with someone hand-editing an SVG at midnight, which is how
the wrong ones got in.

    python3 scripts/build_header_svg.py --write    # redraw from results/figures.json
    python3 scripts/build_header_svg.py            # say what would change

The templates are check_header_svg's own, imported rather than copied: a generator with its own
idea of which number goes where would disagree with the guard, and then one of them is wrong and
nobody knows which. The alt text in README.md is prose and stays hand-written; when the numbers
move this prints the values that sentence has to state.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "scripts"))

from check_header_svg import ALT_FIGURES, TEMPLATES, carries_a_figure  # noqa: E402
try:
    from phishscope.atomic_io import write_text
except ImportError:  # run from scripts/ with the package not yet on the path
    import os as _os, sys as _sys
    _sys.path.insert(0, _os.path.dirname(_os.path.dirname(_os.path.abspath(__file__))))
    from phishscope.atomic_io import write_text

SVG = os.path.join(ROOT, "docs", "img", "PhishScope-header.svg")
FIGURES = os.path.join(ROOT, "results", "figures.json")


def drawn_figures(svg: str) -> list[str]:
    """Every text node that carries a figure, in document order."""
    texts = [text.strip() for text in re.findall(r">([^<>]{1,120})<", svg) if text.strip()]
    return [text for text in texts if carries_a_figure(text)]


def expected_figures(figures: dict) -> list[str]:
    out = []
    for template in TEMPLATES:
        try:
            out.append(template.format(**figures))
        except KeyError as missing:
            raise SystemExit("build_header_svg: figures.json has no %s, which the header template "
                             "%r draws - nothing was written" % (missing, template))
    return out


def redraw(svg: str, figures: dict) -> tuple[str, list[tuple[str, str]]]:
    current = drawn_figures(svg)
    wanted = expected_figures(figures)
    if len(current) != len(wanted):
        raise SystemExit(
            "build_header_svg: the header draws %d figures and %d templates describe them, so this "
            "would be a guess about which number goes where. Draw the missing one by hand once, "
            "then this generator can maintain it.\n  drawn: %s\n  templates: %s"
            % (len(current), len(wanted), current, wanted))
    changes = []
    out = svg
    for old, new in zip(current, wanted):
        if old == new:
            continue
        if out.count(">%s<" % old) != 1:
            raise SystemExit("build_header_svg: %r appears %d times as a text node; refusing to "
                             "guess which one to redraw" % (old, out.count(">%s<" % old)))
        out = out.replace(">%s<" % old, ">%s<" % new)
        changes.append((old, new))
    return out, changes


def main(argv=None) -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--write", action="store_true", help="rewrite the SVG")
    args = parser.parse_args(argv)

    with open(FIGURES, encoding="utf-8") as fh:
        figures = {row["name"]: row["value"] for row in json.load(fh)["figures"]}
    with open(SVG, encoding="utf-8") as fh:
        svg = fh.read()

    redrawn, changes = redraw(svg, figures)
    for old, new in changes:
        print("header: %s -> %s" % (old, new))
    if not changes:
        print("header: %d drawn figures already match results/figures.json" % len(TEMPLATES))
    if changes and args.write:
        write_text(SVG, redrawn)
        print("wrote docs/img/PhishScope-header.svg")

    alt_values = [(name, figures.get(name)) for name in ALT_FIGURES]
    missing = [name for name, value in alt_values if value is None]
    if missing:
        raise SystemExit("build_header_svg: figures.json has no %s for the alt text" % ", ".join(missing))
    print("the README alt text has to state: " + ", ".join("%s=%s" % pair for pair in alt_values))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
