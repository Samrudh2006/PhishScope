#!/usr/bin/env python3
"""Publish the modern-slice membership in the committed predictions, so that number is checkable.

Every other headline figure recomputes from eval/results/predictions_test.csv. The modern slice -
precision 0.997, recall 0.9548, 3.33% of its ham flagged - does not, because membership needs the
per-message authentication evidence and the predictions file did not carry it. That left one
published number outside the reproducible set, which is a worse gap than a wrong number: it is a
number nobody can check.

This adds a `modern_slice` column, derived by the same rule phishscope.evaluate.modern_slice uses
(a message is in the slice when it is from phishing_pot, or the receiving server recorded SPF, DKIM
or DMARC for it), and writes the file back with the column in place. report_eval.py emits the
column too, so a regenerated file keeps it.

    python3 scripts/mark_modern_slice.py           # rewrite the column
    python3 scripts/mark_modern_slice.py --check   # fail when the column is missing or stale
"""

from __future__ import annotations

import argparse
import csv
import json
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PREDICTIONS = os.path.join(ROOT, "eval", "results", "predictions_test.csv")
SCORES = os.path.join(ROOT, "eval", "results", "scores.jsonl")


def membership() -> dict[str, int]:
    """The slice's definition, read from the evidence rather than from the slice's own numbers."""
    out = {}
    with open(SCORES, encoding="utf-8") as fh:
        for line in fh:
            row = json.loads(line)
            if row.get("split") != "test":
                continue
            auth = row.get("auth") or {}
            inside = (row.get("source") == "phishing_pot"
                      or bool(auth.get("spf") or auth.get("dmarc") or auth.get("dkim")))
            out[row["id"]] = 1 if inside else 0
    return out


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--check", action="store_true",
                        help="fail when the column is missing or disagrees with the evidence")
    args = parser.parse_args()

    with open(PREDICTIONS, newline="", encoding="utf-8") as fh:
        reader = csv.DictReader(fh)
        fields = list(reader.fieldnames or [])
        rows = list(reader)

    if args.check:
        if "modern_slice" not in fields:
            print("predictions_test.csv carries no modern_slice column, so the modern slice "
                  "cannot be recomputed from committed files", file=sys.stderr)
            return 1
        expected = membership()
        wrong = [row["id"] for row in rows
                 if str(row.get("modern_slice")) != str(expected.get(row["id"], 0))]
        if wrong:
            print("modern_slice disagrees with the authentication evidence for %d message(s), "
                  "starting %s" % (len(wrong), wrong[0]), file=sys.stderr)
            return 1
        inside = sum(1 for row in rows if str(row.get("modern_slice")) == "1")
        print("modern_slice: %d of %d held-out messages, and every row agrees with the evidence"
              % (inside, len(rows)))
        return 0

    expected = membership()
    if "modern_slice" not in fields:
        fields.append("modern_slice")
    for row in rows:
        row["modern_slice"] = expected.get(row["id"], 0)
    with open(PREDICTIONS, "w", newline="", encoding="utf-8") as fh:
        writer = csv.DictWriter(fh, fieldnames=fields)
        writer.writeheader()
        writer.writerows(rows)
    inside = sum(1 for row in rows if str(row["modern_slice"]) == "1")
    print("wrote modern_slice for %d rows (%d in the slice)" % (len(rows), inside))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
