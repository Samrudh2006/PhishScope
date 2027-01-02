#!/usr/bin/env python3
"""One message, three surfaces, the same three numbers.

The console prints the arithmetic under its evidence list, the exported ticket and the markdown
report print it as a sentence, and the CLI prints it as short lines. They are three renderings of
one bridge, and the failure this exists for is a sentence that goes on describing the previous
model after the numbers move - or a surface that quietly stops printing it at all.

The subject is one real message: docs/samples/huntington-bank-phish.eml, whose Message-ID the
served capture carries as nazario_0:phishing0.mbox#69, the same row the browser record measured.
So the numbers the terminal prints, the numbers the report prints and the numbers the page printed
describe the same message and can be compared directly rather than by coincidence of value.

It reads the rendered CLI text, the rendered markdown report, phishscope.arithmetic.describe()
for the same analysis, the served capture row, and eval/results/console_reasons.json for what the
page printed in the browser - and requires all of them to agree on the contributions, the
intercept, the raw logit and the score. It also requires every terminal line to fit 80 columns,
because the terminal has no wrapping help: that is why it renders its own shorter shape instead of
the console's sentence.

What it does not cover: the prose. The report's sentence and the page's sentence are compared as
strings, because both are generated from the same record and a difference means one of them was
edited alone - but a difference in wording is not a wrong number, and the numbers are what this
decides. The ceiling branch is not reachable from this message, so its wording is unchecked here;
eval/results/console_reasons.json carries the sentence that branch produced in the browser.

    python3 scripts/check_arithmetic_surfaces.py
"""

from __future__ import annotations

import json
import os
import re
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

SAMPLE = os.path.join(ROOT, "docs", "samples", "huntington-bank-phish.eml")
CAPTURE = os.path.join(ROOT, "docs", "data", "replay.json")
RECORD = os.path.join(ROOT, "eval", "results", "console_reasons.json")
WIDTH = 80

NUMBER = re.compile(r"-?\d+(?:\.\d+)?")


def numbers_in(text: str) -> dict:
    """The three numbers out of a rendered terminal block, read from the text itself."""
    out = {}
    for line in text.splitlines():
        if line.startswith("arithmetic  :"):
            found = NUMBER.findall(line)
            if len(found) >= 3:
                out["contributions"], out["intercept"], out["raw"] = [float(v) for v in found[:3]]
    return out


def main() -> int:
    from phishscope import arithmetic
    from phishscope.analyzer import analyze_file
    from phishscope.report import render_markdown, render_text

    for path in (SAMPLE, CAPTURE, RECORD):
        if not os.path.exists(path):
            print("PROBLEM %s is missing: this check has no subject to compare"
                  % os.path.relpath(path, ROOT))
            return 1

    analysis = analyze_file(SAMPLE)
    described = arithmetic.describe(analysis.score_detail, analysis.score, analysis.findings)
    if not described:
        print("cannot decide: the sample's score_detail is not the fitted bridge, so there is no "
              "arithmetic to compare across surfaces (0 surfaces compared)")
        return 3

    problems = []
    capture = json.load(open(CAPTURE, encoding="utf-8"))
    row = next((item for item in capture.get("items") or []
                if (item.get("email") or {}).get("message_id") == analysis.parsed.message_id), None)
    if not row:
        print("PROBLEM docs/data/replay.json carries no row with this sample's Message-ID (%s), so "
              "the page's numbers are for a different message and cannot be compared with the "
              "terminal's" % analysis.parsed.message_id)
        return 1
    record = json.load(open(RECORD, encoding="utf-8"))
    page = record.get("arithmetic") or {}

    # 1. The terminal: short lines, inside 80 columns, present in the rendered text.
    terminal = arithmetic.terminal_lines(analysis, width=WIDTH)
    if not terminal:
        problems.append("phishscope/arithmetic.py renders no terminal lines for this message")
    over = [line for line in terminal if len(line) > WIDTH]
    if over:
        problems.append("%d terminal line(s) run past %d columns, widest %d: %r"
                        % (len(over), WIDTH, max(len(line) for line in over), over[0]))
    text = render_text(analysis)
    for line in terminal:
        if line not in text:
            problems.append("the CLI's own output does not carry this arithmetic line: %r" % line)
    from_text = numbers_in(text)
    if len(from_text) != 3:
        problems.append("the CLI's output carries no 'arithmetic  :' line with three numbers, so "
                        "the terminal says nothing about how the score was reached")

    # 2. The report: the document sentence, and it is the page's sentence.
    markdown = render_markdown(analysis)
    sentence = arithmetic.sentence(analysis)
    if not sentence:
        problems.append("phishscope/arithmetic.py renders no sentence for this message")
    elif f"**Score arithmetic.** {sentence}" not in markdown:
        problems.append("the markdown report does not carry the arithmetic sentence")
    if sentence and page.get("panel_text") and sentence != page["panel_text"]:
        problems.append("the report and the console print different sentences for the same message, "
                        "so one of them was edited alone:\n    report: %s\n    page:   %s"
                        % (sentence, page["panel_text"]))

    # 3. The numbers, on every surface that has one.
    sources = {
        "the terminal text": from_text,
        "the bridge": {"contributions": described["contributions"],
                       "intercept": described["intercept"], "raw": described["raw"]},
        "the served capture row": {"contributions": row["score_detail"]["contributions_total"],
                                   "intercept": row["score_detail"]["intercept"],
                                   "raw": row["score_detail"]["raw_points"]},
        "the browser record": {"contributions": page.get("contributions"),
                               "intercept": page.get("intercept"), "raw": page.get("raw")},
    }
    for name, values in sources.items():
        for field, expected in sources["the bridge"].items():
            if values.get(field) is None:
                problems.append("%s carries no %s" % (name, field))
            elif abs(round(float(values[field]), 3) - round(float(expected), 3)) > 0.0005:
                problems.append("%s says %s is %r and the bridge says %r"
                                % (name, field, values[field], expected))
    if int(row.get("score")) != described["score"] or int(page.get("score", -1)) != described["score"]:
        problems.append("the score is %r in the capture and %r in the browser record and the "
                        "bridge gives %r" % (row.get("score"), page.get("score"),
                                             described["score"]))

    if problems:
        for problem in problems:
            print("PROBLEM " + problem)
        print("examined one message (%s) on %d surface(s), %d terminal line(s), widest %d columns"
              % (analysis.parsed.message_id, len(sources),
                 len(terminal), max((len(line) for line in terminal), default=0)))
        return 1

    print("ok  %s is printed on %d surface(s) with the same four numbers (contributions %s, "
          "intercept %s, raw %s, score %d): the CLI in %d line(s) inside %d columns, the report and "
          "the page in one sentence each, the served capture row and the browser record agreeing"
          % (analysis.parsed.message_id, len(sources), arithmetic._n(described["contributions"]),
             arithmetic._n(described["intercept"]), arithmetic._n(described["raw"]),
             described["score"], len(terminal), max((len(line) for line in terminal), default=0)))
    return 0


if __name__ == "__main__":
    sys.exit(main())
