"""Produce every number quoted in the README.

Loads the cached evidence vectors, applies the frozen model(s) and writes the
metrics, sweeps, per-source tables and error lists to ``eval/results``.

    python3 scripts/report_eval.py --scores eval/results/scores.jsonl

Nothing here refits anything: the weights file is the only source of
coefficients, so a number in the README can always be traced back to
``scripts/fit_weights.py`` and the dev split.

A change to what the engine sees - a phrase list, a rule, a weight in
``phishscope/`` - runs score, fit, score, report, in that order:

    python3 scripts/score_pack.py --pack data/pack --cache eval/results/scores.jsonl
    python3 scripts/fit_weights.py
    python3 scripts/score_pack.py --pack data/pack --cache eval/results/scores.jsonl
    python3 scripts/report_eval.py

The second score is not a duplicate. The cache is keyed on the engine
fingerprint, and that fingerprint includes ``weights.json``, so the refit
invalidates every cached row the moment it writes: this script then refuses with
"the score cache holds 0 rows and the corpus manifest has 16786". The refusal is
right and it is the point - the alternative is reporting the previous model's
scores under the new model's name, which is how a refit once published numbers
that described weights no longer on disk. Skipping the second score costs 81
seconds and nothing else.
"""

from __future__ import annotations

import argparse
import csv
import json
import math
import os
import platform
import statistics
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from phishscope.evaluate import (apply_model, confusion, engine_fingerprint, features_fingerprint, flag_threshold,
                                 load_cache, modern_slice, per_source, prf, roc_auc, sweep)
from phishscope.scoring import model_digest


def metrics_block(rows: list[dict], threshold: int) -> dict:
    counts = confusion(rows, threshold)
    precision, recall, f1 = prf(counts["tp"], counts["fp"], counts["fn"])
    ham = [r for r in rows if r["label"] == "ham"]
    spam = [r for r in rows if r["label"] == "spam"]
    phish = [r for r in rows if r["label"] == "phishing"]
    ham_fp = sum(1 for r in ham if r["score"] >= threshold)
    return {
        "n": len(rows),
        "phishing": len(phish),
        "spam": len(spam),
        "ham": len(ham),
        "threshold": threshold,
        "tp": counts["tp"], "fp": counts["fp"], "tn": counts["tn"], "fn": counts["fn"],
        "precision": round(precision, 4),
        "recall": round(recall, 4),
        "f1": round(f1, 4),
        "accuracy": round((counts["tp"] + counts["tn"]) / len(rows), 4) if rows else 0.0,
        "roc_auc": round(roc_auc(rows), 4),
        "ham_false_positive_rate": round(ham_fp / len(ham), 4) if ham else None,

        "ham_flagged": sum(1 for r in rows if r["label"] == "ham" and r["score"] >= threshold),
        "spam_detection_rate": round(sum(1 for r in spam if r["score"] >= threshold) / len(spam), 4) if spam else None,
    }


def errors_markdown(rows: list[dict], threshold: int, limit: int = 20) -> str:
    fps = sorted([r for r in rows if r["score"] >= threshold and r["label"] != "phishing"],
                 key=lambda r: -r["score"])[:limit]
    fns = sorted([r for r in rows if r["score"] < threshold and r["label"] == "phishing"],
                 key=lambda r: r["score"])[:limit]
    total_fp = sum(1 for r in rows if r["score"] >= threshold and r["label"] != "phishing")
    total_fn = sum(1 for r in rows if r["score"] < threshold and r["label"] == "phishing")
    out = [f"# Errors at threshold {threshold}", "",
           f"False positives: {total_fp} of {sum(1 for r in rows if r['label'] != 'phishing')}",
           f"False negatives: {total_fn} of {sum(1 for r in rows if r['label'] == 'phishing')}", ""]
    out.append("## Highest-scoring non-phishing mail")
    for row in fps:
        out.append(f"- `{row['score']}` {row['source']} `{row['from_domain']}` {row['subject'][:90]}")
        for note in row.get("top", []):
            out.append(f"  - {note}")
    out.append("")
    out.append("## Lowest-scoring phishing mail")
    for row in fns:
        out.append(f"- `{row['score']}` {row['source']} `{row['from_domain']}` {row['subject'][:90]}")
        for note in row.get("top", []):
            out.append(f"  - {note}")
    return "\n".join(out) + "\n"


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--scores", default="eval/results/scores.jsonl")
    parser.add_argument("--model", default="phishscope/weights.json")
    parser.add_argument("--noauth-model", default="eval/results/weights_noauth.json")
    parser.add_argument("--out-dir", default="eval/results")
    parser.add_argument("--threshold", type=int, default=None,
                        help="report at this cutoff instead of the model's fitted one. The model "
                             "file keeps its own thresholds, so a change to the model can be "
                             "measured with the operating point held fixed - two variables moving "
                             "at once is two numbers nobody can attribute.")
    args = parser.parse_args()

    rows = load_cache(args.scores)

    # A partial cache must produce no verdict at all. A killed re-score once left 1,282 rows
    # and this script printed "n=1,282, AUC 0.000" - absurd, so it was caught by eye. The
    # dangerous version is a shortfall small enough to look plausible, and a number that
    # exists gets quoted while a caveat does not travel with it. So the count is checked
    # against the corpus manifest, and a shortfall stops the run before anything is written.
    manifest_path = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                                 "eval", "corpus_manifest.json")
    if os.path.exists(manifest_path):
        with open(manifest_path, encoding="utf-8") as fh:
            expected = len(json.load(fh)["messages"])
        if len(rows) != expected:
            missing = expected - len(rows)
            print("REFUSING: the score cache holds %d rows and the corpus manifest has %d "
                  "(%s). A partial cache describes part of the corpus, so any metric computed "
                  "from it would be a number with a denominator nobody can see. Re-run "
                  "scripts/score_pack.py until it reports the full count."
                  % (len(rows), expected,
                     "missing %d" % missing if missing > 0 else "%d extra" % -missing),
                  file=sys.stderr)
            return 2

    with open(args.model, "r", encoding="utf-8") as fh:
        model = json.load(fh)
    fitted = flag_threshold(model["thresholds"])
    threshold = args.threshold if args.threshold is not None else fitted

    # The shipped numbers are the engine's own: every row in the cache carries the
    # score and verdict analyze_bytes produced, at the engine fingerprint this run
    # checks. apply_model re-derives a score from cached features, which is what an
    # alternative model needs, but it does not apply scoring.evidence_ceiling, so
    # using it here published recall 0.9173 for a set the engine calls 0.9150.
    scored = rows
    test = [r for r in scored if r["split"] == "test"]
    dev = [r for r in scored if r["split"] == "dev"]
    test_modern = modern_slice(test)

    # Which engine and which fit produced these numbers. A metrics file with no
    # provenance is a set of numbers that can outlive the model it describes, which
    # is exactly what happened when the URL-token fix changed the features and the
    # weights were not refit. scripts/check_fit_freshness.py holds these to the
    # engine on disk.
    report: dict = {
        "fit": {
            "engine": engine_fingerprint(),
            "features": features_fingerprint(),
            "weights_digest": model_digest(args.model),
            "shape": (model.get("trained_on") or {}).get("shape", "unrecorded"),
            "features_hash_in_weights": (model.get("trained_on") or {}).get("features_hash"),
            "dropped_codes": len(model.get("dropped_codes") or []),
            "threshold_rule": model.get("threshold_rule"),
        },
        "model": {"file": args.model, "thresholds": model["thresholds"],
                  "threshold_override": args.threshold,
                  "fitted_threshold": fitted,
                  "trained_on": model.get("trained_on", {}), "dev_metrics": model.get("dev_metrics", {})},
        "test_pooled": metrics_block(test, threshold),
        "test_modern_slice": metrics_block(test_modern, threshold),
        "dev_pooled": metrics_block(dev, threshold),
    }

    if os.path.exists(args.noauth_model):
        with open(args.noauth_model, "r", encoding="utf-8") as fh:
            noauth = json.load(fh)
        noauth_threshold = flag_threshold(noauth["thresholds"])
        scored_noauth = apply_model(rows, noauth)
        test_noauth = [r for r in scored_noauth if r["split"] == "test"]
        report["noauth_model"] = {
            "file": args.noauth_model,
            "thresholds": noauth["thresholds"],
            "trained_on": noauth.get("trained_on", {}),
            "test_pooled": metrics_block(test_noauth, noauth_threshold),
            "test_modern_slice": metrics_block(modern_slice(test_noauth), noauth_threshold),
        }

    os.makedirs(args.out_dir, exist_ok=True)
    with open(os.path.join(args.out_dir, "metrics.json"), "w", encoding="utf-8") as fh:
        json.dump(report, fh, indent=2)

    table = sweep(test)
    with open(os.path.join(args.out_dir, "sweep_test.csv"), "w", encoding="utf-8", newline="") as fh:
        writer = csv.DictWriter(fh, fieldnames=list(table[0].keys()))
        writer.writeheader()
        writer.writerows(table)

    sources = per_source(test, threshold)
    with open(os.path.join(args.out_dir, "per_source_test.csv"), "w", encoding="utf-8", newline="") as fh:
        writer = csv.DictWriter(fh, fieldnames=list(sources[0].keys()))
        writer.writeheader()
        writer.writerows(sources)
    report["per_source_test"] = sources
    # The same rows keyed by source, so a figure can cite one slice by name instead of by its
    # position in a list. results/figures.json cites these: an index into a list that is built
    # in corpus order is not a stable citation, and a citation that silently moves is worse
    # than none.
    with open(os.path.join(args.out_dir, "per_source.json"), "w", encoding="utf-8") as fh:
        json.dump({row["source"]: row for row in sources}, fh, indent=1)
        fh.write("\n")
    alt = model.get("alternative_threshold") or {}
    if alt.get("malicious"):
        report["fit"]["alternative_test"] = metrics_block(test, math.ceil(float(alt["malicious"])))

    # The modern slice's membership is published in the predictions, so its numbers are
    # recomputable from a clone instead of being a figure nobody can check.
    modern_ids = {row["id"] for row in modern_slice(test)}
    with open(os.path.join(args.out_dir, "predictions_test.csv"), "w", encoding="utf-8", newline="") as fh:
        writer = csv.writer(fh)
        # No elapsed_ms column. Wall-clock timing from one machine on one run is not
        # reproducible, and one non-reproducible column makes the whole file non-reproducible:
        # anyone who diffs it finds noise, learns to ignore the diff, and then ignores a real
        # change hiding in it. The timing goes to eval/results/score_timing.json, where the
        # machine, the run count and the percentiles are named as the measurement they are.
        writer.writerow(["id", "source", "label", "score", "verdict", "from_domain", "subject",
                         "modern_slice"])
        for row in sorted(test, key=lambda r: -r["score"]):
            writer.writerow([row["id"], row["source"], row["label"], row["score"], row["verdict"],
                             row["from_domain"], row["subject"],
                             1 if row["id"] in modern_ids else 0])

    # The per-message cost, kept out of the predictions file and stated as what it is: one
    # run, one machine, wall clock. Percentiles rather than a mean, because a triage queue
    # feels the tail.
    timings = sorted(float(row.get("elapsed_ms") or 0.0) for row in test
                     if row.get("verdict") != "error")
    if timings:
        def at(q):
            return round(timings[min(len(timings) - 1, int(round(q * (len(timings) - 1))))], 2)
        timing = {
            "source": "eval/results/scores.jsonl (the score cache this report was computed from)",
            "what": "wall-clock milliseconds per held-out message, timed inside phishscope.analyzer",
            "runtime": "CPython %s on %s" % (platform.python_version(), platform.platform()),
            "engine": engine_fingerprint(),
            "runs": 1,
            "n": len(timings),
            "median_ms": round(statistics.median(timings), 2),
            "p90_ms": at(0.90),
            "p95_ms": at(0.95),
            "p99_ms": at(0.99),
            "max_ms": round(timings[-1], 2),
            "mean_ms": round(statistics.fmean(timings), 2),
            "caveat": ("one run on one machine, so this number changes between runs. It is not in "
                       "predictions_test.csv for that reason: a committed file that moves on every "
                       "run teaches a reader to ignore its diff."),
        }
        with open(os.path.join(args.out_dir, "score_timing.json"), "w", encoding="utf-8") as fh:
            json.dump(timing, fh, indent=2)
            fh.write("\n")

    with open(os.path.join(args.out_dir, "errors_test.md"), "w", encoding="utf-8") as fh:
        fh.write(errors_markdown(test, threshold))

    with open(os.path.join(args.out_dir, "metrics.json"), "w", encoding="utf-8") as fh:
        json.dump(report, fh, indent=2)

    for key in ("test_pooled", "test_modern_slice"):
        block = report[key]
        print(f"{key}: n={block['n']} P={block['precision']:.3f} R={block['recall']:.3f} "
              f"F1={block['f1']:.3f} AUC={block['roc_auc']:.3f} hamFP={block['ham_false_positive_rate']}")
    if "noauth_model" in report:
        for key in ("test_pooled", "test_modern_slice"):
            block = report["noauth_model"][key]
            print(f"noauth/{key}: n={block['n']} P={block['precision']:.3f} R={block['recall']:.3f} "
                  f"F1={block['f1']:.3f} AUC={block['roc_auc']:.3f} hamFP={block['ham_false_positive_rate']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
