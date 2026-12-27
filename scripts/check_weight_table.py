#!/usr/bin/env python3
"""The four-shape weight table is a measurement, not a paragraph.

Every figure in it is read from eval/results/weight_floors.json, and the shipped
weights file must be the shape the table marks as shipped. A refit that changes a
number, or a page that keeps an old one, fails here rather than reading plausibly.

    python3 scripts/check_weight_table.py
"""

from __future__ import annotations

import json
import os
import re
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
FLOORS = os.path.join(ROOT, "eval", "results", "weight_floors.json")
WEIGHTS = os.path.join(ROOT, "phishscope", "weights.json")
FACTS = os.path.join(ROOT, "docs", "facts.html")
README = os.path.join(ROOT, "README.md")
SHIPPED = "sign_lock"


def _read(path: str) -> str:
    with open(path, encoding="utf-8") as fh:
        return fh.read()


def main() -> int:
    for path in (FLOORS, WEIGHTS, FACTS, README):
        if not os.path.exists(path):
            print("FAIL missing %s" % os.path.relpath(path, ROOT), file=sys.stderr)
            return 1
    floors = json.loads(_read(FLOORS))["variants"]
    facts = _read(FACTS)
    readme = _read(README)
    weights = json.loads(_read(WEIGHTS))
    problems: list[str] = []

    for key, variant in floors.items():
        test, dev = variant["test"], variant["dev"]
        row = "<td>%.4f</td><td>%.4f</td><td>%.4f</td><td>%.4f</td>" % (
            dev["f1"], test["precision"], test["recall"], test["f1"])
        if row not in facts:
            problems.append("the facts page does not carry the %s row (%s)" % (key, row))

    shipped, rejected = floors.get(SHIPPED), floors.get("drop_negatives")
    if not shipped or not rejected:
        problems.append("weight_floors.json has no %s/drop_negatives pair to compare" % SHIPPED)
    else:
        for metric in ("precision", "recall", "f1"):
            for value in (rejected["test"][metric], shipped["test"][metric]):
                if ("%.4f" % value) not in readme:
                    problems.append("README does not carry the drop_negatives %s figure %.4f"
                                    % (metric, value))

    trained = weights.get("trained_on") or {}
    if trained.get("shape") != SHIPPED:
        problems.append("phishscope/weights.json was fitted with shape %r, the page says %r"
                        % (trained.get("shape"), SHIPPED))
    kept = set(weights.get("weights") or {})
    # The shipped shape keeps its negative coefficients on purpose: they are the
    # codes that argue for innocence, pinned so a negative weight cannot turn them
    # into a reason to call a message malicious. The count is measured and shown.
    negatives = sorted(code for code, value in (weights.get("weights") or {}).items() if value < 0)
    if shipped and negatives and len(negatives) != len(shipped["negative_weights"]):
        problems.append("the shipped fit has %d negative weights, the table says %d"
                        % (len(negatives), len(shipped["negative_weights"])))

    if problems:
        for problem in problems:
            print("FAIL " + problem, file=sys.stderr)
        return 1
    print("ok  %d shapes on the page, %d codes and %d pinned negative weights in the shipped fit"
          % (len(floors), len(kept), len(negatives)))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
