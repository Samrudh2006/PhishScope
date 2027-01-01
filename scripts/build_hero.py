#!/usr/bin/env python3
"""The hero band shows a real scan, generated from the engine rather than written by hand.

The page's first screen is what a reader judges the tool by, and for a while it was a headline
and prose: nothing on it was the tool's own output. This builds the card that sits beside the
headline - one committed message, its real score, its real verdict, and the three findings that
carried the most weight - by running the analyser on the fixture and rendering what came back.

    python3 scripts/build_hero.py --write    # regenerate the card in docs/index.html
    python3 scripts/check_hero.py            # the guard: the card must match a fresh analysis

The message is `tests/fixtures/signals/phish-dmarc_fail.eml`, which is already committed as a
canary for the engine's own tests, so the card cannot show a result the tool cannot reproduce.
The output is static HTML with no script: it paints with the page, and the console link beside it
is where a reader runs their own message.
"""

from __future__ import annotations

import argparse
import hashlib
import html
import json
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from phishscope.analyzer import analyze_file  # noqa: E402

PAGE = os.path.join(ROOT, "docs", "index.html")
RECORD = os.path.join(ROOT, "eval", "results", "hero_scan.json")
FIXTURE = os.path.join(ROOT, "tests", "fixtures", "signals", "phish-dmarc_fail.eml")
START = "<!-- hero-scan:start -->"
END = "<!-- hero-scan:end -->"
TOP_N = 3


def card() -> str:
    """The card's HTML, from a real analysis of the committed fixture."""
    analysis = analyze_file(FIXTURE)
    reasons = sorted(analysis.findings, key=lambda f: getattr(f, "contribution", 0), reverse=True)
    rows = []
    for finding in reasons[:TOP_N]:
        rows.append(
            '    <li><span class="hcode">%s</span>'
            '<span class="hnote">%s</span>'
            '<b>%+.1f</b></li>'
            % (html.escape(finding.code),
               html.escape(finding.note or finding.category),
               float(getattr(finding, "contribution", 0.0))))
    return "\n".join([
        '<div class="hscan">',
        '  <div class="hscan-head"><span class="hscan-k">scanned, committed fixture</span>'
        '<span class="hscan-v hscan-v-%s">%s</span></div>'
        % (html.escape(analysis.verdict), html.escape(analysis.verdict.upper())),
        '  <p class="hscan-subject">%s</p>' % html.escape(analysis.parsed.subject or "(no subject)"),
        '  <div class="hscan-score"><b>%d</b><span>/100</span></div>' % analysis.score,
        '  <ul class="hscan-why">',
        *rows,
        '  </ul>',
        # Pluralised from the count the generator already knows. "(s)" is a form-template habit
        # and it reads as unfinished next to a real number on the first screen of the page.
        '  <p class="hscan-foot">%d %s fired; the %s that carried the most weight are above. '
        '<a href="./console.html?run=1">run your own .eml</a></p>'
        % (len(analysis.findings), "finding" if len(analysis.findings) == 1 else "findings",
           "three" if len(reasons) >= TOP_N else ("one" if len(reasons) == 1 else "two")),
        '</div>',
    ])


def record() -> dict:
    """The card's numbers, in the file every number on the page has to come from.

    `shown` is the string the page renders, because a checker looking for a figure finds the
    figure as written: "+6.6" is what a reader sees, and 6.646057059142672 is not.
    """
    analysis = analyze_file(FIXTURE)
    reasons = sorted(analysis.findings, key=lambda f: getattr(f, "contribution", 0), reverse=True)
    return {
        "message": os.path.relpath(FIXTURE, ROOT),
        "sha256": hashlib.sha256(open(FIXTURE, "rb").read()).hexdigest(),
        "score": analysis.score,
        "score_shown": "%d" % analysis.score,
        "verdict": analysis.verdict,
        "findings_total": len(analysis.findings),
        "findings": [{"code": f.code, "note": f.note or f.category,
                      "contribution": round(float(getattr(f, "contribution", 0.0)), 6),
                      "shown": "%+.1f" % float(getattr(f, "contribution", 0.0))}
                     for f in reasons[:TOP_N]],
        "source": "scripts/build_hero.py",
    }


def splice(text: str, fragment: str) -> str:
    start = text.index(START) + len(START)
    end = text.index(END)
    return text[:start] + "\n" + fragment + "\n  " + text[end:]


def main(argv=None) -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--write", action="store_true", help="rewrite the card in docs/index.html")
    args = parser.parse_args(argv)

    with open(PAGE, encoding="utf-8") as fh:
        text = fh.read()
    if START not in text or END not in text:
        print("docs/index.html has no %s / %s markers" % (START, END))
        return 1
    updated = splice(text, card())
    if args.write:
        with open(PAGE, "w", encoding="utf-8") as fh:
            fh.write(updated)
        with open(RECORD, "w", encoding="utf-8") as fh:
            json.dump(record(), fh, indent=2)
            fh.write("\n")
        print("hero card written from %s, numbers recorded in %s"
              % (os.path.relpath(FIXTURE, ROOT), os.path.relpath(RECORD, ROOT)))
        return 0
    if updated != text:
        print("the hero card does not match a fresh analysis: run scripts/build_hero.py --write")
        return 1
    # The record the page's numbers have to come from must match too: check_page finds the
    # figures there, so a record that disagrees with a fresh analysis is the page and the file
    # telling two stories about the same message.
    with open(RECORD, encoding="utf-8") as fh:
        committed = json.load(fh)
    if committed != record():
        print("eval/results/hero_scan.json does not match a fresh analysis: run "
              "scripts/build_hero.py --write")
        return 1
    print("1 page checked against 1 fixture: the hero card matches a fresh analysis")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
