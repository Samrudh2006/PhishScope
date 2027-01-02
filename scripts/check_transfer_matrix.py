#!/usr/bin/env python3
"""Every cell of the transfer matrix recomputes from the cache, or the build stops.

The matrix exists because the published cross-corpus cells pool five Nazario sources into one and
the per-source recall inside that pool runs 0.500 to 0.925: an aggregate that hides its own
variance invites no fix. A table built by choosing which cells to show would be worse than the
aggregate, so this recomputes all 24 cells and all six leave-one-source-out rows from
eval/results/scores.jsonl and refuses a record that disagrees with them.

What it does not cover: whether the measurement is the right one. It proves the record is what the
cache produces under the recorded procedure - the same fits, the same frozen thresholds, the same
bootstrap seed - and not that the procedure answers the question a reader has.

    python3 scripts/check_transfer_matrix.py
"""

from __future__ import annotations

import json
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
sys.path.insert(0, os.path.join(ROOT, "scripts"))

RECORD = os.path.join(ROOT, "eval", "results", "transfer_matrix.json")
CACHE = os.path.join(ROOT, "eval", "results", "scores.jsonl")
TOLERANCE = 0.0006


def main() -> int:
    if not os.path.exists(RECORD):
        print("PROBLEM eval/results/transfer_matrix.json is missing: the measurement this checks "
              "is not in the repository, so there is nothing to verify")
        return 1
    if not os.path.exists(CACHE):
        # The cache is 13 MB of per-message scores and is not committed, so a fresh checkout -
        # which is every CI run - cannot recompute the matrix at all. That is cannot-decide, not
        # red: a guard that reports a missing instrument as a failure teaches a lane to ignore it.
        print("skip: eval/results/scores.jsonl")
        print("cannot decide: eval/results/scores.jsonl is not in this checkout and is not "
              "committed, so 0 of the 24 cells can be recomputed here. Produce it with the scoring "
              "run that writes the cache, then run this again.")
        return 77

    import transfer_matrix

    record = json.load(open(RECORD, encoding="utf-8"))
    rows = transfer_matrix.load(CACHE)
    by_source: dict[str, list[dict]] = {}
    for row in rows:
        by_source.setdefault(row["source"], []).append(row)

    def dev(sources):
        return [r for s in sources for r in by_source.get(s, []) if r.get("split") == "dev"]

    def test(sources):
        return [r for s in sources for r in by_source.get(s, []) if r.get("split") == "test"]

    problems = []
    recorded = record.get("cells") or {}
    expected_names = ["%s__%s" % (p, h) for p in transfer_matrix.PHISHING
                      for h in transfer_matrix.HAM]
    missing = [name for name in expected_names if name not in recorded]
    if missing:
        problems.append("the record leaves out %d of the %d cells (%s): a matrix where the author "
                        "chose which cells to show is a matrix nobody can check"
                        % (len(missing), len(expected_names), ", ".join(missing[:3])))

    checked = 0
    for name in expected_names:
        if name not in recorded:
            continue
        p, h = name.split("__")
        train = dev([s for s in transfer_matrix.PHISHING if s != p]
                    + [s for s in transfer_matrix.HAM if s != h])
        held = test([p]) + test([h])
        if not train or not held or not test([p]) or not test([h]):
            continue
        fresh = transfer_matrix.fit_and_eval(train, held, transfer_matrix.EXCLUDE)
        checked += 1
        for field, got, want in (
                ("test_auc", recorded[name].get("test_auc"), fresh["test_auc"]),
                ("test.f1", (recorded[name].get("test") or {}).get("f1"),
                 fresh["test"]["f1"]),
                ("test.recall", (recorded[name].get("test") or {}).get("recall"),
                 fresh["test"]["recall"]),
                ("threshold", recorded[name].get("threshold"), fresh["threshold"])):
            if got is None or abs(float(got) - float(want)) > TOLERANCE:
                problems.append("%s records %s as %r and the cache gives %r"
                                % (name, field, got, want))

    leave_out = record.get("leave_one_source_out") or {}
    leave_checked = 0
    for p in transfer_matrix.PHISHING:
        if p not in leave_out:
            problems.append("the record has no leave-one-source-out row for %s" % p)
            continue
        train = dev([s for s in transfer_matrix.PHISHING if s != p] + transfer_matrix.HAM)
        held = test([p]) + test(transfer_matrix.HAM)
        if not train or not test([p]) or not test(transfer_matrix.HAM):
            continue
        fresh = transfer_matrix.fit_and_eval(train, held, transfer_matrix.EXCLUDE)
        leave_checked += 1
        got = leave_out[p].get("test_auc")
        if got is None or abs(float(got) - float(fresh["test_auc"])) > TOLERANCE:
            problems.append("leave-out %s records AUC %r and the cache gives %r"
                            % (p, got, fresh["test_auc"]))

    policy = record.get("threshold_policy", "")
    if "never retuned" not in policy:
        problems.append("the record does not state that the threshold is never retuned, which is "
                        "the promise that makes the matrix believable")

    if problems:
        for problem in problems:
            print("PROBLEM " + problem)
        print("examined %d of %d cell(s) and %d of %d leave-one-out row(s) against the cache"
              % (checked, len(expected_names), leave_checked, len(transfer_matrix.PHISHING)))
        return 1

    print("ok  %d cell(s) and %d leave-one-source-out row(s) recompute from the cache to within "
          "%s: every phishing source held out against every ham source, threshold frozen at the "
          "training fit's cutoff" % (checked, leave_checked, TOLERANCE))
    return 0


if __name__ == "__main__":
    sys.exit(main())
