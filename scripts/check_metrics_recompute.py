#!/usr/bin/env python3
"""Recompute the headline numbers from a committed file, with no corpus and no model run.

The corpus packs are gitignored, so a clone cannot re-run the evaluation end to end. It can do
this: `eval/results/predictions_test.csv` is committed and carries one row per held-out message
with its true label and the score the shipped engine gave it. Everything in the pooled block and
the per-source table is a function of those two columns plus the cutoff, so a stranger can check
the headline numbers with nothing but the repository.

The method, stated so it can be repeated by hand:

  cutoff      ceil(weights.json thresholds.malicious), the same function the product uses;
  predicted   score >= cutoff is a flag; a flag on a row whose label is not `phishing` is a
              false positive, whatever the row is (ham and spam both count here);
  ham FP rate the share of rows labelled `ham` that were flagged - a different denominator
              from precision, which counts every non-phishing row as a negative;
  per source  the same arithmetic within each corpus, with Wilson intervals on the proportions;
  AUC         rank based (Mann-Whitney), ties counted as half.

What this cannot recompute, and therefore does not claim: the modern slice, which needs the
per-message authentication evidence that the committed predictions do not carry. The guard
prints that gap rather than quietly leaving it out.

    python3 scripts/check_metrics_recompute.py
"""

from __future__ import annotations

import csv
import json
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from phishscope.evaluate import confusion, flag_threshold, per_source, prf, roc_auc  # noqa: E402

PREDICTIONS = os.path.join(ROOT, "eval", "results", "predictions_test.csv")
METRICS = os.path.join(ROOT, "eval", "results", "metrics.json")
WEIGHTS = os.path.join(ROOT, "phishscope", "weights.json")


def load_rows(path: str = PREDICTIONS) -> list[dict]:
    rows = []
    with open(path, newline="", encoding="utf-8") as fh:
        for record in csv.DictReader(fh):
            rows.append({"label": record["label"], "score": int(record["score"]),
                         "source": record["source"], "id": record["id"]})
    return rows


def pooled(rows: list[dict], cutoff: int) -> dict:
    counts = confusion(rows, cutoff)
    precision, recall, f1 = prf(counts["tp"], counts["fp"], counts["fn"])
    ham = [r for r in rows if r["label"] == "ham"]
    spam = [r for r in rows if r["label"] == "spam"]
    phish = [r for r in rows if r["label"] == "phishing"]
    return {
        "n": len(rows), "phishing": len(phish), "spam": len(spam), "ham": len(ham),
        "threshold": cutoff,
        "tp": counts["tp"], "fp": counts["fp"], "tn": counts["tn"], "fn": counts["fn"],
        "precision": round(precision, 4), "recall": round(recall, 4), "f1": round(f1, 4),
        "accuracy": round((counts["tp"] + counts["tn"]) / len(rows), 4) if rows else 0.0,
        "roc_auc": round(roc_auc(rows), 4),
        "ham_false_positive_rate": round(sum(1 for r in ham if r["score"] >= cutoff) / len(ham), 4) if ham else None,
        "spam_detection_rate": round(sum(1 for r in spam if r["score"] >= cutoff) / len(spam), 4) if spam else None,
    }


def main() -> int:
    import argparse
    parser = argparse.ArgumentParser()
    parser.add_argument("--predictions", default=PREDICTIONS)
    parser.add_argument("--metrics", default=METRICS)
    args = parser.parse_args()
    with open(WEIGHTS, encoding="utf-8") as fh:
        cutoff = flag_threshold(json.load(fh)["thresholds"])
    with open(args.metrics, encoding="utf-8") as fh:
        committed = json.load(fh)
    rows = load_rows(args.predictions)
    mine = pooled(rows, cutoff)
    theirs = committed["test_pooled"]
    problems = []
    print(f"recomputing from {os.path.relpath(args.predictions, ROOT)} ({len(rows)} rows), "
          f"cutoff {cutoff} from weights.json")
    for key in ("n", "phishing", "ham", "tp", "fp", "tn", "fn", "precision", "recall", "f1",
                "accuracy", "roc_auc", "ham_false_positive_rate", "spam_detection_rate"):
        got, want = mine[key], theirs.get(key)
        if got != want:
            problems.append(f"pooled {key}: recomputed {got}, committed {want}")
        else:
            print(f"  ok  pooled {key:24s} {got}")

    committed_sources = {row["source"]: row for row in committed["per_source_test"]}
    for row in per_source(rows, cutoff):
        want = committed_sources.get(row["source"])
        if want is None:
            problems.append(f"{row['source']}: recomputed but not in the committed table")
            continue
        for key in ("n", "positives", "negatives", "tp", "fp", "tn", "fn", "recall", "fp_rate",
                    "recall_ci_low", "recall_ci_high", "fp_rate_ci_low", "fp_rate_ci_high"):
            if row.get(key) != want.get(key):
                problems.append(f"{row['source']} {key}: recomputed {row.get(key)}, committed {want.get(key)}")
        if all(row.get(k) == want.get(k) for k in ("n", "tp", "fp", "recall", "fp_rate")):
            print(f"  ok  {row['source']:22s} n={row['n']:>5} recall={row['recall']} fp_rate={row['fp_rate']}")

    print(f"  not recomputable from this file: {', '.join(sorted(set(committed) - {'test_pooled', 'per_source_test'}))}"
          f" - the modern slice needs per-message authentication evidence the predictions do not carry")
    if problems:
        for problem in problems:
            print(f"FAIL {problem}", file=sys.stderr)
        return 1
    print(f"ok  the pooled block and all {len(committed_sources)} per-source rows recompute exactly from "
          f"the committed predictions")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
