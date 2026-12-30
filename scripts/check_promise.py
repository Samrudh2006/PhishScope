#!/usr/bin/env python3
"""Fails when the promise, the fitter's floor and the page stop agreeing.

`phishscope/promise.json` records what this tool commits to: a precision floor on the
held-out split. The fitter chooses its threshold on dev under a stricter floor derived
from that promise, and the page states both. Those three used to be independent - a 0.90
dev floor in the fitter, a 0.9529 measurement on the page, nothing between them - and a
refit walked the operating point to 46.5 with precision at 0.951 while satisfying every
constraint it had been given.

This check is the connection:

  * the dev floor has to be the promise plus the worst observed dev-to-test gap, computed
    here from the recorded gap rather than trusted;
  * the shipped weights have to name that dev floor in their threshold rule, so a model
    fitted under the old floor cannot sit in the repository looking compliant;
  * the page has to state the promise, at the number the promise file holds.

    python3 scripts/check_promise.py
"""

from __future__ import annotations

import json
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PROMISE = os.path.join(ROOT, "phishscope", "promise.json")
WEIGHTS = os.path.join(ROOT, "phishscope", "weights.json")
PAGE = os.path.join(ROOT, "docs", "METHOD.md")


def main() -> int:
    with open(PROMISE, encoding="utf-8") as fh:
        promise = json.load(fh)
    with open(WEIGHTS, encoding="utf-8") as fh:
        weights = json.load(fh)
    page = open(PAGE, encoding="utf-8").read()

    problems = []
    for field in ("precision_floor", "dev_floor", "gap_observed", "why", "dev_floor_why"):
        if field not in promise:
            problems.append("promise.json has no %r" % field)
    if problems:
        for problem in problems:
            print("FAIL " + problem, file=sys.stderr)
        return 1

    floor = float(promise["precision_floor"])
    dev_floor = float(promise["dev_floor"])
    gap = promise["gap_observed"]
    # The gap is test minus dev, so the case that threatens the promise is the most
    # negative one: a fit exactly at the dev floor lands at floor + min_gap on test.
    # Getting this sign wrong is easy and it makes the floor look 0.002 too low when it
    # is not - the guard computes it rather than trusting the number in the file.
    worst = float(gap["min"])
    needed = floor - worst
    if dev_floor + 1e-9 < needed:
        problems.append(
            "the dev floor %.3f is below what the promise needs: with a worst observed gap "
            "of %+.4f (test minus dev), a fit at the floor lands at %.4f on test, under the "
            "promise %.3f. The floor has to be at least %.4f"
            % (dev_floor, worst, dev_floor + worst, floor, needed))

    rule = weights.get("threshold_rule") or ""
    if ("%.3f" % dev_floor) not in rule:
        problems.append(
            "the shipped weights say %r, which does not name the dev floor %.3f from "
            "promise.json - the model in the repository was fitted under a different "
            "constraint than the one this repository promises" % (rule, dev_floor))

    if ("%.2f" % floor) not in page:
        problems.append(
            "docs/METHOD.md does not state the precision promise %.2f, so the page and the "
            "fitter are not describing the same commitment" % floor)

    if problems:
        for problem in problems:
            print("FAIL " + problem, file=sys.stderr)
        return 1
    print("promise: held-out precision >= %.2f, fitted on dev under a %.3f floor "
          "(worst observed dev-to-test gap %+.4f, so the floor needs %.4f), stated on the "
          "page and in the shipped model's rule" % (floor, dev_floor, worst, needed))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
