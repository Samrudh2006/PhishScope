#!/usr/bin/env python3
"""Every negative weight the served console shows has an explanation the page can print.

The console prints an evidence list: signed contributions, each with the note the engine attached.
A negative contribution is the model saying that a flag which sounds incriminating is already
counted by something stronger, and printed alone the line reads as the tool arguing with itself -
"-5.28 1 high-risk link(s)" under a malicious verdict. So the CLI and the markdown report print
the reason underneath the line, from NEGATIVE_WEIGHT_REASONS in phishscope/report.py. The console
did not, because its renderer is JavaScript and the map is Python; scripts/build_negative_reasons.py
now renders that map into docs/data/negative_reasons.json and docs/app.js reads it.

What this checks, over the files the page actually serves:

  * docs/data/negative_reasons.json parses and every entry is a non-empty sentence;
  * docs/data/replay.json - the capture behind the queue - carries no finding with a negative
    contribution whose code is missing from that map, because that row would print its number and
    nothing that explains it. This is the half that reads the served data rather than the map:
    the map can be complete and the capture can still show a code nobody explained;
  * docs/app.js fetches ./data/negative_reasons.json and carries none of the reasons verbatim,
    because a copy in the script is the drift the generated file exists to prevent;
  * eval/results/console_reasons.json records the browser check, and the sentence it says it saw
    is one of the reasons in the served map - a record that names a sentence the page cannot
    print is a record of something that did not happen.

What this does not cover: whether the sentence reaches the screen. Placement, colour and wrapping
are a layout question and this reads files. That is what the record is for, and it is why the
record is checked against the served map rather than trusted.

    python3 scripts/check_console_reasons.py
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
REASONS = os.path.join(ROOT, "docs", "data", "negative_reasons.json")
CAPTURE = os.path.join(ROOT, "docs", "data", "replay.json")
SCRIPT = os.path.join(ROOT, "docs", "app.js")
RECORD = os.path.join(ROOT, "eval", "results", "console_reasons.json")
STYLES = os.path.join(ROOT, "docs", "styles.css")

FETCH = "./data/negative_reasons.json"


def _luminance(hex_colour: str) -> float:
    h = hex_colour.lstrip("#")
    channels = [int(h[i:i + 2], 16) / 255 for i in (0, 2, 4)]
    linear = [c / 12.92 if c <= 0.03928 else ((c + 0.055) / 1.055) ** 2.4 for c in channels]
    return 0.2126 * linear[0] + 0.7152 * linear[1] + 0.0722 * linear[2]


def _contrast(fg: str, bg: str) -> float:
    a, b = _luminance(fg), _luminance(bg)
    hi, lo = max(a, b), min(a, b)
    return round((hi + 0.05) / (lo + 0.05), 2)


def _css_variable(name: str) -> str:
    match = re.search(r"--%s:\s*(#[0-9a-fA-F]{6})" % re.escape(name),
                      open(STYLES, encoding="utf-8").read())
    return match.group(1).lower() if match else ""


def record_checks(record: dict) -> list:
    """What the record claims, against the files that decide whether it can be true.

    The record is the only evidence that the text reaches the screen, and a record nobody
    checks is a sentence. So its arithmetic has to close, its two surfaces have to say the same
    thing, its contrast has to reconcile with the colours it names and with the stylesheet those
    colours come from, and every picture it points at has to be the picture it measured.
    """
    problems = []

    contrast = record.get("reason_contrast") or {}
    fg, bg = contrast.get("fg", ""), contrast.get("bg", "")
    if not fg or not bg:
        problems.append("eval/results/console_reasons.json records no reason contrast: the text "
                        "that explains the numbers is the lowest-contrast text on the page, so the "
                        "ratio is the measurement that says whether it can be read")
    else:
        measured = _contrast(fg, bg)
        if abs(measured - float(contrast.get("ratio", 0))) > 0.01:
            problems.append("the record says the reason text measures %r:1 and its own two "
                            "colours %s on %s give %r:1"
                            % (contrast.get("ratio"), fg, bg, measured))
        if measured < 4.5:
            problems.append("the reason text measures %r:1 on %s, below the 4.5:1 WCAG AA asks "
                            "for text this size" % (measured, bg))
        if fg != _css_variable("ink-3"):
            problems.append("the record measured %s for the reason text and docs/styles.css "
                            "--ink-3 is %s: the stylesheet moved and the record describes the "
                            "previous colours" % (fg, _css_variable("ink-3")))
        if bg != _css_variable("paper"):
            problems.append("the record measured the reason text on %s and docs/styles.css --paper "
                            "is %s" % (bg, _css_variable("paper")))

    arithmetic = record.get("arithmetic") or {}
    if not arithmetic:
        problems.append("eval/results/console_reasons.json records no arithmetic sentence")
    else:
        parts = (float(arithmetic.get("contributions", 0)), float(arithmetic.get("intercept", 0)))
        raw = float(arithmetic.get("raw", 0))
        if abs(round(parts[0] + parts[1], 3) - raw) > 0.0015:
            problems.append("the record's own sentence does not close: %r + %r is %r and it "
                            "states %r raw" % (parts[0], parts[1], round(parts[0] + parts[1], 3), raw))
        panel = arithmetic.get("panel_text", "")
        ticket = arithmetic.get("ticket_line", "")
        if not panel:
            problems.append("the record carries no panel_text for the arithmetic sentence")
        else:
            for label, value in (("contributions", parts[0]), ("intercept", parts[1]),
                                 ("raw", raw)):
                shown = ("%g" % value)
                if shown not in panel:
                    problems.append("the panel text does not state the %s it records (%s)"
                                    % (label, shown))
            if ticket and ticket != "- Score arithmetic: " + panel:
                problems.append("the panel and the ticket do not say the same thing: %r against %r"
                                % (panel, ticket))
        column = arithmetic.get("column_sum")
        if column is None:
            problems.append("the record carries no column_sum: the total a reader gets by adding "
                            "the printed rows is the one number on that page they can check")
        elif abs(float(column) - parts[0]) >= 0.005 and ("adding them gives %g" % float(column)) not in panel:
            problems.append("adding the printed rows gives %r and the sentence does not say so: a "
                            "reader who adds the column finds a disagreement the page leaves "
                            "unexplained" % (float(column),))
        if not arithmetic.get("not_fitted_says_nothing"):
            problems.append("the record does not state that a non-fitted model prints no "
                            "arithmetic, which is the branch that keeps the page from describing "
                            "the wrong bridge")

    links = record.get("links_table") or {}
    if links.get("text_lines_after") != 1:
        problems.append("the record says the host cell renders on %r line(s): a bare IPv4 broken "
                        "mid-address reads as two values"
                        % (links.get("text_lines_after"),))
    if "#dUrlsSection table.mini td:nth-child(2) { white-space: nowrap" not in open(
            STYLES, encoding="utf-8").read():
        problems.append("docs/styles.css no longer holds the host cell on one line, so the "
                        "measurement in the record describes a rule that is gone")

    for field in ("screenshot", "arithmetic_screenshot", "links_screenshot"):
        path = record.get(field)
        digest_field = field + "_sha256"
        if not path:
            problems.append("eval/results/console_reasons.json names no %s" % field)
            continue
        full = os.path.join(ROOT, path)
        if not os.path.exists(full):
            problems.append("the record names %s and it is not in the repository" % path)
            continue
        if hashlib.sha256(open(full, "rb").read()).hexdigest() != record.get(digest_field):
            problems.append("the record's %s does not match %s: the picture and the record are of "
                            "different runs" % (digest_field, path))
    return problems


def main() -> int:
    for path, what in ((REASONS, "the reasons the page prints"),
                       (CAPTURE, "the capture the queue serves"),
                       (SCRIPT, "the console's renderer"),
                       (RECORD, "the record of the browser check")):
        if not os.path.exists(path):
            print("PROBLEM %s is missing: %s has nothing to read"
                  % (os.path.relpath(path, ROOT), what))
            return 1

    try:
        reasons = json.load(open(REASONS, encoding="utf-8")).get("reasons") or {}
    except ValueError as exc:
        print("PROBLEM docs/data/negative_reasons.json is not valid JSON: %s" % exc)
        return 1
    try:
        capture = json.load(open(CAPTURE, encoding="utf-8"))
    except ValueError as exc:
        print("PROBLEM docs/data/replay.json is not valid JSON: %s" % exc)
        return 1

    problems = []
    if not reasons:
        problems.append("docs/data/negative_reasons.json carries no reasons, so the console has "
                        "nothing to print for any negative weight")
    empty = sorted(code for code, reason in reasons.items() if not str(reason).strip())
    if empty:
        problems.append("%d reason(s) are empty: %s" % (len(empty), ", ".join(empty)))

    items = capture.get("items") or []
    negative = 0
    codes = set()
    unexplained = {}
    for item in items:
        for finding in item.get("findings") or []:
            if float(finding.get("contribution") or 0) >= 0:
                continue
            negative += 1
            code = finding.get("code")
            codes.add(code)
            if code not in reasons:
                unexplained.setdefault(code, item.get("capture_id") or "?")
    for code, where in sorted(unexplained.items()):
        problems.append("the capture shows %r with a negative weight (first at %s) and "
                        "docs/data/negative_reasons.json has no entry for it, so that row prints "
                        "a number with nothing that explains it" % (code, where))

    source = open(SCRIPT, encoding="utf-8").read()
    if FETCH not in source:
        problems.append("docs/app.js never fetches %s: the page would print no reason for any "
                        "negative weight" % FETCH)
    copied = sorted(code for code, reason in reasons.items()
                    if str(reason).strip() and str(reason) in source)
    if copied:
        problems.append("%d reason(s) appear verbatim in docs/app.js (%s): the console is meant "
                        "to read the generated file, and a copy drifts from phishscope/report.py "
                        "the first time one of them changes"
                        % (len(copied), ", ".join(copied)))

    try:
        record = json.load(open(RECORD, encoding="utf-8"))
    except ValueError as exc:
        print("PROBLEM eval/results/console_reasons.json is not valid JSON: %s" % exc)
        return 1
    for field in ("checked_on", "url", "viewport", "incident", "reason_shown",
                  "negatives_in_data", "negatives_rendered", "reason_left_px", "note_left_px"):
        if field not in record:
            problems.append("eval/results/console_reasons.json has no %s" % field)
    shown = record.get("reason_shown")
    if shown is not None and shown not in reasons.values():
        problems.append("the record says the browser showed %r, which is not one of the reasons "
                        "the page can print from docs/data/negative_reasons.json" % (shown,))

    problems.extend(record_checks(record))

    if problems:
        for problem in problems:
            print("PROBLEM " + problem)
        print("examined %d replay item(s), %d negative finding(s), %d distinct code(s) against "
              "%d reason(s) in the served map" % (len(items), negative, len(codes), len(reasons)))
        return 1

    print("ok  %d replay item(s), %d negative finding(s), %d distinct code(s): every negative "
          "weight in the served capture has a reason in docs/data/negative_reasons.json (%d "
          "entries), docs/app.js reads that file and carries none of the sentences, and the "
          "record's sentence is one of them" % (len(items), negative, len(codes), len(reasons)))
    return 0


if __name__ == "__main__":
    sys.exit(main())
