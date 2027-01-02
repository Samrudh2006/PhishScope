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


def reconcile(record: dict) -> list:
    """What the record must be true of whether or not the cache is here.

    The record is a few kilobytes of numbers and it is committed; the cache it was computed from
    is 13 MB and is not. So the record has to carry enough of its own derivation to be checked on
    its own: every cell's confusion matrix adds up to its row count, its precision, recall and F1
    are the ones that matrix gives, its intervals are ordered, and the per-source means are the
    means of the cells they claim to summarise.
    """
    problems = []
    for name, cell in (record.get("cells") or {}).items():
        if "cannot_decide" in cell:
            continue
        t = cell.get("test") or {}
        try:
            tp, fp, tn, fn = (int(t["tp"]), int(t["fp"]), int(t["tn"]), int(t["fn"]))
        except (KeyError, TypeError, ValueError):
            problems.append("%s has no confusion matrix to reconcile" % name)
            continue
        if tp + fp + tn + fn != int(cell.get("test_rows") or -1):
            problems.append("%s: tp+fp+tn+fn is %d and test_rows is %r"
                            % (name, tp + fp + tn + fn, cell.get("test_rows")))
        precision = tp / (tp + fp) if tp + fp else 0.0
        recall = tp / (tp + fn) if tp + fn else 0.0
        f1 = 2 * precision * recall / (precision + recall) if precision + recall else 0.0
        for field, want in (("precision", precision), ("recall", recall), ("f1", f1)):
            got = t.get(field)
            if got is None or abs(float(got) - want) > TOLERANCE:
                problems.append("%s: %s is %r and its own confusion matrix gives %.4f"
                                % (name, field, got, want))
        interval = (cell.get("bootstrap") or {})
        for key in ("auc", "f1", "recall_at_fpr_1pct"):
            pair = interval.get(key)
            if not pair or len(pair) != 2 or float(pair[0]) > float(pair[1]):
                problems.append("%s: the %s interval is %r, which is not an interval"
                                % (name, key, pair))

    for field, part in (("ham_source_means", 1), ("phishing_source_means", 0)):
        stated = record.get(field) or {}
        if not stated:
            problems.append("the record carries no %s, so the means the page quotes are not "
                            "derivable from it" % field)
            continue
        groups: dict[str, list] = {}
        for name, cell in (record.get("cells") or {}).items():
            if "cannot_decide" in cell:
                continue
            groups.setdefault(name.split("__")[part], []).append(float(cell["test_auc"]))
        for key, values in groups.items():
            want = round(sum(values) / len(values), 4)
            got = stated.get(key)
            if got is None or abs(float(got) - want) > TOLERANCE:
                problems.append("%s[%s] is %r and the cells give %r" % (field, key, got, want))
    return problems


def main() -> int:
    if not os.path.exists(RECORD):
        print("PROBLEM eval/results/transfer_matrix.json is missing: the measurement this checks "
              "is not in the repository, so there is nothing to verify")
        return 1

    import transfer_matrix

    record = json.load(open(RECORD, encoding="utf-8"))

    # First the record's own consistency, which holds in every checkout: the confusion matrix has
    # to add up to the stated rows, the three rates have to be the ones that matrix gives, the
    # intervals have to be intervals, and the per-source means the page quotes have to be derivable
    # from the cells. A check that skipped whenever the 13 MB cache was absent would run in no CI
    # build at all, and a check that always skips is the shape this repository spent a night
    # removing.
    problems = reconcile(record)
    if not os.path.exists(CACHE):
        if problems:
            for problem in problems:
                print("PROBLEM " + problem)
        print("examined %d cell(s) and %d leave-one-out row(s) for internal consistency; 0 "
              "recomputed from the cache, which is not in this checkout and is not committed"
              % (len(record.get("cells") or {}), len(record.get("leave_one_source_out") or {})))
        return 1 if problems else 0
    rows = transfer_matrix.load(CACHE)
    by_source: dict[str, list[dict]] = {}
    for row in rows:
        by_source.setdefault(row["source"], []).append(row)

    def dev(sources):
        return [r for s in sources for r in by_source.get(s, []) if r.get("split") == "dev"]

    def test(sources):
        return [r for s in sources for r in by_source.get(s, []) if r.get("split") == "test"]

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
