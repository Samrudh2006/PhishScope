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
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
REASONS = os.path.join(ROOT, "docs", "data", "negative_reasons.json")
CAPTURE = os.path.join(ROOT, "docs", "data", "replay.json")
SCRIPT = os.path.join(ROOT, "docs", "app.js")
RECORD = os.path.join(ROOT, "eval", "results", "console_reasons.json")

FETCH = "./data/negative_reasons.json"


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
    shot = record.get("screenshot")
    if shot:
        path = os.path.join(ROOT, shot)
        if not os.path.exists(path):
            problems.append("the record names %s as the screenshot and it is not in the repository, "
                            "so the picture it describes cannot be opened" % shot)
        else:
            digest = hashlib.sha256(open(path, "rb").read()).hexdigest()
            if digest != record.get("screenshot_sha256"):
                problems.append("the record's screenshot_sha256 does not match %s: the picture and "
                                "the record are of different runs" % shot)
    else:
        problems.append("eval/results/console_reasons.json names no screenshot")
    shown = record.get("reason_shown")
    if shown is not None and shown not in reasons.values():
        problems.append("the record says the browser showed %r, which is not one of the reasons "
                        "the page can print from docs/data/negative_reasons.json" % (shown,))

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
