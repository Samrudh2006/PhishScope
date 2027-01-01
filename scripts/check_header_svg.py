#!/usr/bin/env python3
"""The figures drawn into the README header must be the figures the evaluation measured.

docs/img/PhishScope-header.svg is the first thing anyone sees on the repository page. Its
numbers are drawn as text, so no page guard reads them and no token sweep sees them, and it
shipped saying "0.961 precision on 5,116 messages", "1.22% ham false positives, 18 of 1,475"
and "0.447 cross-corpus recall" long after every one of those had been superseded - the last
of them a figure no result file has ever owned. Nothing failed, because nothing read the image.

So this reads the numbers out of the SVG's own text nodes, matches each to the label drawn with
it, and compares it against results/figures.json, which is generated from the result files. A
number drawn into the header that this table does not know about is a failure too: an unchecked
number is how the header drifted in the first place.

    python3 scripts/check_header_svg.py
"""

from __future__ import annotations

import json
import os
import re
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SVG = os.path.join(ROOT, "docs", "img", "PhishScope-header.svg")
README = os.path.join(ROOT, "README.md")
FIGURES = os.path.join(ROOT, "results", "figures.json")

# Every text node in the header that carries a number, written as the template it has to equal.
# {figure name} is filled from results/figures.json, so the drawn text and the measured value
# cannot disagree, and the label under each figure is part of the template rather than a
# separate assertion: "0.953" alone could mean anything, "PRECISION ON 5,112 MESSAGES" cannot.
TEMPLATES = (
    "{Precision}",
    "PRECISION ON {Held-out messages} MESSAGES",
    "{Held-out ham messages} ARE HAM",
    "{Ham flagged}",
    "{Ham flagged, count} OF {Held-out ham messages}",
    "{Cross-corpus AUC, Nazario to phishing_pot}",
    "{Cross-corpus AUC, phishing_pot to Nazario} THE OTHER WAY",
)

# The figures a reader who cannot see the image has to be told in the alt text.
ALT_FIGURES = (
    "Precision", "Held-out messages", "Ham flagged", "Ham flagged, count",
    "Held-out ham messages", "Cross-corpus AUC, Nazario to phishing_pot",
    "Cross-corpus AUC, phishing_pot to Nazario",
)


FIGURE_SHAPES = (
    re.compile(r"\d+\.\d+"),          # 0.953, 0.649
    re.compile(r"\d+(\.\d+)?%"),        # 1.90%
    re.compile(r"\d[\d,]* of [\d,]+", re.I),  # 140 of 1,475
    re.compile(r"\d{1,3}(,\d{3})+"),   # 5,112
)


def carries_a_figure(text: str) -> bool:
    """A drawn number in a shape a figure takes. This keeps a URL or a word like "samrudh2006"
    from reading as an unchecked figure, without letting a real one through."""
    return any(shape.search(text) for shape in FIGURE_SHAPES)


def texts_of(svg: str) -> list[str]:
    return [text.strip() for text in re.findall(r">([^<>]{1,120})<", svg) if text.strip()]


def _states(text: str, value: str) -> bool:
    """Is this figure stated, as a number of its own?

    A plain substring test is fooled by any longer number that contains it: the alt text's
    "5,112 messages" contains "12", so a ham count corrected from 12 to 13 still passed this
    check. The boundary is "not preceded by a digit, comma or dot, and not followed by one",
    which is what makes "12" a figure rather than a fragment of "5,112" or "0.12".
    """
    pattern = r"(?<![\d,.])" + re.escape(value) + r"(?![\d,.])"
    return re.search(pattern, text) is not None


def main() -> int:
    with open(FIGURES, encoding="utf-8") as fh:
        figures = {row["name"]: row["value"] for row in json.load(fh)["figures"]}
    with open(SVG, encoding="utf-8") as fh:
        drawn = texts_of(fh.read())
    with open(README, encoding="utf-8") as fh:
        readme = fh.read()
    # The alt text specifically, not the whole README: a figure stated in the table below the
    # image is not a substitute for telling a reader who cannot see the image what it draws.
    alts = re.findall(r'<img[^>]*alt="([^"]*)"[^>]*>', readme)
    header_alt = " ".join(alt for alt in alts if "PhishScope" in alt)

    problems = []
    expected = []
    for template in TEMPLATES:
        try:
            want = template.format(**figures)
        except KeyError as missing:
            problems.append(f"the header template {template!r} names {missing} which figures.json "
                            f"does not carry, so the drawn number has no owner")
            continue
        expected.append(want)
        if want not in drawn:
            near = [text for text in drawn if re.search(r"\d", text)]
            problems.append(f"the header does not draw {want!r} (it draws {near}) - the image and "
                            f"results/figures.json disagree")

    # A number drawn into the header with no template above would never be checked, which is
    # exactly how the previous generation of figures survived four re-runs.
    for text in drawn:
        if carries_a_figure(text) and text not in expected:
            problems.append(f"the header draws {text!r}, which no template in this check derives, "
                            f"so nothing owns that number")

    for name in ALT_FIGURES:
        value = figures.get(name)
        if value is None:
            problems.append(f"figures.json has no entry named {name!r}, which the alt text has to state")
        elif not _states(header_alt, value):
            problems.append(f"the README alt text does not state {value!r} ({name}), so a reader who "
                            f"cannot see the image is told an older number or none")

    if problems:
        for problem in problems:
            print(f"header: {problem}", file=sys.stderr)
        return 1
    print(f"header: {len(TEMPLATES)} drawn figures match results/figures.json, no drawn number is "
          f"unaccounted for, and the README alt text states all {len(ALT_FIGURES)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
