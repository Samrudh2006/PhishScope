"""The README header is the first thing on the repository page, and its numbers are drawn text.

It shipped "0.961 precision on 5,116 messages", "1.22% ham false positives, 18 of 1,475" and
"0.447 cross-corpus recall" - three superseded numbers, the last of which no result file ever
owned - and nothing failed, because no guard read the image. These tests prove the check reads
it, and that it goes red when the image or the alt text drifts.
"""

from __future__ import annotations

import json
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "scripts"))

import check_header_svg  # noqa: E402

SVG = os.path.join(ROOT, "docs", "img", "PhishScope-header.svg")
README = os.path.join(ROOT, "README.md")
FIGURES = os.path.join(ROOT, "results", "figures.json")


def _run(monkeypatch, tmp_path, svg_text=None, readme_text=None):
    svg = tmp_path / "header.svg"
    readme = tmp_path / "README.md"
    svg.write_text(svg_text if svg_text is not None else open(SVG, encoding="utf-8").read(),
                   encoding="utf-8")
    readme.write_text(readme_text if readme_text is not None else open(README, encoding="utf-8").read(),
                      encoding="utf-8")
    monkeypatch.setattr(check_header_svg, "SVG", str(svg))
    monkeypatch.setattr(check_header_svg, "README", str(readme))
    monkeypatch.setattr(check_header_svg, "FIGURES", FIGURES)
    return check_header_svg.main()


def test_the_header_matches_the_figures(monkeypatch, tmp_path):
    assert _run(monkeypatch, tmp_path) == 0


def test_a_superseded_number_fails(monkeypatch, tmp_path):
    """Break the number the header actually draws, not a literal from a past release: the
    old version replaced ">0.953<", which stopped existing the moment the precision moved,
    so the test mutated nothing and passed a file it had not changed."""
    figures = {row["name"]: row["value"] for row in json.load(open(FIGURES, encoding="utf-8"))["figures"]}
    current = figures["Precision"]
    stale_value = "0.961" if current != "0.961" else "0.111"
    stale = open(SVG, encoding="utf-8").read().replace(">%s<" % current, ">%s<" % stale_value, 1)
    assert ">%s<" % stale_value in stale, "the mutation did not land: nothing was changed"
    assert _run(monkeypatch, tmp_path, svg_text=stale) == 1


def test_a_drawn_number_with_no_owner_fails(monkeypatch, tmp_path):
    # Read the drawn value instead of hardcoding it: a fixed string matches nothing the
    # moment the number moves, and a replace that matches nothing makes this test pass
    # while testing nothing.
    svg = open(SVG, encoding="utf-8").read()
    drawn = [line for line in svg.splitlines() if "THE OTHER WAY" in line][0]
    extra = svg.replace(drawn, drawn + " 0.447")
    assert _run(monkeypatch, tmp_path, svg_text=extra) == 1


def test_stale_alt_text_fails(monkeypatch, tmp_path):
    # Read the pair the header currently states instead of hardcoding it. A fixed
    # string here goes stale the moment the count is corrected, and a replace that
    # matches nothing makes this test pass without testing anything - which is what
    # happened when the ham count was fixed from 140 to 28.
    import json

    figures = {f["name"]: f["value"]
               for f in json.load(open(FIGURES, encoding="utf-8"))["figures"]}
    current = "(%s of %s)" % (figures["Ham flagged, count"], figures["Held-out ham messages"])
    wrong = int(figures["Ham flagged, count"].replace(",", "")) + 1
    stale_pair = "(%d of %s)" % (wrong, figures["Held-out ham messages"])
    readme = open(README, encoding="utf-8").read()
    assert current in readme, "the alt text no longer states %r" % current
    stale = readme.replace(current, stale_pair)
    assert stale != readme
    assert _run(monkeypatch, tmp_path, readme_text=stale) == 1
