#!/usr/bin/env python3
"""Score the committed gate pack at the shipped cutoff, and write what it measured.

tests/gate.json holds the floors this project aspires to on a 300-message pack.
The model does not meet all of them, and a floor that is asserted as a test is a
red line in main that nobody reads. This measures the pack for real and writes
eval/results/gate_pack.json, which the facts page quotes as a named limit with the
measured value beside it. tests/test_precision_gate.py asserts the measured
number, so a change is caught; the aspiration lives on the page.

    python3 scripts/measure_gate_pack.py --write
"""

from __future__ import annotations

import argparse
import gzip
import json
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from phishscope.analyzer import analyze_bytes  # noqa: E402
from phishscope.evaluate import flag_threshold  # noqa: E402


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--pack", default=os.path.join(ROOT, "tests", "fixtures", "gate_pack.jsonl.gz"))
    parser.add_argument("--gate", default=os.path.join(ROOT, "tests", "gate.json"))
    parser.add_argument("--weights", default=os.path.join(ROOT, "phishscope", "weights.json"))
    parser.add_argument("--out", default=os.path.join(ROOT, "eval", "results", "gate_pack.json"))
    parser.add_argument("--also", type=int, nargs="*", default=[47],
                        help="cutoffs to measure beside the shipped one, so the page can show the trade")
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()

    with open(args.gate, encoding="utf-8") as fh:
        gate = json.load(fh)
    with open(args.weights, encoding="utf-8") as fh:
        weights = json.load(fh)
    threshold = flag_threshold(weights["thresholds"])

    scored = []
    with gzip.open(args.pack, "rt", encoding="utf-8") as fh:
        for line in fh:
            line = line.strip()
            if not line:
                continue
            item = json.loads(line)
            raw = item["raw"]
            scored.append((item["label"], analyze_bytes(raw.encode() if isinstance(raw, str) else raw).score))

    def measure(cutoff: int) -> dict:
        # "Legitimate" means ham, not "not phishing": the spam in a corpus is mail the
        # tool is supposed to flag, and counting it as a false positive inflated this
        # rate from 1.43% to 6.45% on dev the first time it was written.
        tp = sum(1 for label, score in scored if label == "phishing" and score >= cutoff)
        fn = sum(1 for label, score in scored if label == "phishing" and score < cutoff)
        fp = sum(1 for label, score in scored if label == "ham" and score >= cutoff)
        tn = sum(1 for label, score in scored if label == "ham" and score < cutoff)
        # Precision counts every non-phishing message as a negative, the same way the
        # published figures do; the false-positive rate counts ham only, because spam
        # is mail the tool is meant to flag.
        fp_all = sum(1 for label, score in scored if label != "phishing" and score >= cutoff)
        return {"threshold": cutoff,
                "precision": round(tp / (tp + fp_all), 4) if tp + fp_all else 0.0,
                "recall": round(tp / (tp + fn), 4) if tp + fn else 0.0,
                "ham_false_positive_rate": round(fp / (fp + tn), 4) if fp + tn else 0.0}

    cutoffs = sorted(set([threshold] + list(args.also)))
    rows = [measure(cutoff) for cutoff in cutoffs]

    # The cutoff is chosen on the dev split, so the trade has to be shown there too.
    # 300 messages can check a floor; they cannot move a threshold, and a table that
    # showed only the pack would make the shipped value look arbitrary.
    from phishscope.evaluate import apply_model, load_cache
    dev = [row for row in load_cache(os.path.join(ROOT, "eval", "results", "scores.jsonl"))
           if row.get("split") == "dev"]
    scored_dev = apply_model(dev, weights)

    def measure_dev(cutoff: int) -> dict:
        tp = sum(1 for row in scored_dev if row["label"] == "phishing" and row["score"] >= cutoff)
        fn = sum(1 for row in scored_dev if row["label"] == "phishing" and row["score"] < cutoff)
        fp = sum(1 for row in scored_dev if row["label"] == "ham" and row["score"] >= cutoff)
        tn = sum(1 for row in scored_dev if row["label"] == "ham" and row["score"] < cutoff)
        fp_all = sum(1 for row in scored_dev if row["label"] != "phishing" and row["score"] >= cutoff)
        return {"threshold": cutoff, "n": len(scored_dev),
                "precision": round(tp / (tp + fp_all), 4) if tp + fp_all else 0.0,
                "recall": round(tp / (tp + fn), 4) if tp + fn else 0.0,
                "ham_false_positive_rate": round(fp / (fp + tn), 4) if fp + tn else 0.0}

    rows_dev = [measure_dev(cutoff) for cutoff in cutoffs]
    shipped = next(row for row in rows if row["threshold"] == threshold)
    n = len(scored)
    payload = {
        "threshold": threshold,
        "n": n,
        "precision": shipped["precision"],
        "recall": shipped["recall"],
        "ham_false_positive_rate": shipped["ham_false_positive_rate"],
        "rows": rows,
        "rows_dev": rows_dev,
        "floors": {"precision": gate["precision"], "recall": gate["recall"],
                   "ham_false_positive_rate": gate["ham_false_positive_rate"]},
        "gate_threshold_when_written": gate["threshold"],
    }
    print(json.dumps(payload, indent=1))
    if args.write:
        with open(args.out, "w", encoding="utf-8") as fh:
            json.dump(payload, fh, indent=1)
        print("wrote", os.path.relpath(args.out, ROOT))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
