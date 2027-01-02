#!/usr/bin/env python3
"""Publish the reasons behind negative weights as data the page can read.

The CLI and the markdown report explain a negative contribution by looking it up in
scoring.NEGATIVE_WEIGHT_REASONS. The console cannot: its renderer is JavaScript and the map is
Python. The alternatives were to duplicate fourteen strings in app.js, where they would drift, or to
put the reason in the verdict data, which changes features_fingerprint and demands a refit that moves
every published number - a model change bought to deliver a sentence.

So the map is rendered into a data file beside the page, the way figures.json and the digests
already are, and `--check` refuses a file that has drifted from the Python map. The refusal is
itself proven: scripts/check_guards_can_fail.py edits one string in the served JSON and requires
this script to go red. One source, no refit, and the page explains itself.

    python3 scripts/build_negative_reasons.py --write
    python3 scripts/build_negative_reasons.py --check
"""

from __future__ import annotations

import json
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
OUT = os.path.join(ROOT, "docs", "data", "negative_reasons.json")


def payload() -> dict:
    sys.path.insert(0, ROOT)
    from phishscope.report import NEGATIVE_WEIGHT_REASONS

    return {
        "what": "why a flag can carry a negative weight, in the reader's terms: which signal already "
                "carries the same evidence. Rendered from phishscope/report.py; do not edit by hand.",
        "reasons": dict(sorted(NEGATIVE_WEIGHT_REASONS.items())),
    }


def main(argv=None) -> int:
    args = set(argv if argv is not None else sys.argv[1:])
    text = json.dumps(payload(), indent=1, ensure_ascii=False) + "\n"
    if "--write" in args:
        os.makedirs(os.path.dirname(OUT), exist_ok=True)
        with open(OUT, "w", encoding="utf-8") as fh:
            fh.write(text)
        print("wrote %s (%d reason(s))" % (os.path.relpath(OUT, ROOT),
                                           len(payload()["reasons"])))
        return 0
    if "--check" in args:
        if not os.path.exists(OUT):
            print("PROBLEM docs/data/negative_reasons.json is missing, so the console has no "
                  "explanation for any negative weight it prints. Run "
                  "scripts/build_negative_reasons.py --write to render it from the map in "
                  "phishscope/report.py")
            return 1
        with open(OUT, encoding="utf-8") as fh:
            committed = fh.read()
        if committed != text:
            print("PROBLEM docs/data/negative_reasons.json does not match the map in "
                  "phishscope/report.py: NEGATIVE_WEIGHT_REASONS changed and the page's copy did "
                  "not, so the console prints a sentence the CLI no longer prints. Run "
                  "scripts/build_negative_reasons.py --write")
            return 1
        print("ok  docs/data/negative_reasons.json matches phishscope/report.py: %d reason(s), each "
              "naming the signal that already carries the evidence" % len(payload()["reasons"]))
        return 0
    print(text)
    return 0


if __name__ == "__main__":
    sys.exit(main())
