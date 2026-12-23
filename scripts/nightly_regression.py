"""Nightly regression gate: fail the build when the measured numbers drop.

What runs here is the committed 300-message gate pack (150 phishing, 150 ham of
real public mail), not the 5,116-message held-out split. That is a deliberate,
stated subset: the full corpus is roughly 200 MB of third-party downloads and
would put a nightly job at the mercy of three external servers, while this pack
is in the repository and produces the same kind of number on every run. The
README says which subset the nightly covers and which numbers it therefore
cannot protect.

The comparison is against ``eval/results/nightly_baseline.json``, which records
the engine fingerprint it was written with. A deterministic engine should
reproduce its numbers exactly, so any drop fails; a change of engine fingerprint
is reported, because a re-measured baseline has to be a deliberate commit.

    python3 scripts/nightly_regression.py            # check
    python3 scripts/nightly_regression.py --write    # re-baseline (a commit)
"""

from __future__ import annotations

import argparse
import gzip
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from phishscope.analyzer import analyze_bytes   # noqa: E402
from phishscope.evaluate import ENGINE, flag_threshold  # noqa: E402
from phishscope import scoring                  # noqa: E402

BASELINE = "eval/results/nightly_baseline.json"
PACK = "tests/fixtures/gate_pack.jsonl.gz"


def load_pack(path: str) -> list[dict]:
    opener = gzip.open if path.endswith(".gz") else open
    with opener(path, "rt", encoding="utf-8") as fh:
        return [json.loads(line) for line in fh if line.strip()]


def measure(pack: str = PACK) -> dict:
    rows = load_pack(pack)
    model = scoring.load_model()
    threshold = flag_threshold(model["thresholds"]) if model else 47
    tp = fp = fn = tn = 0
    for row in rows:
        raw = row["raw"].encode() if isinstance(row["raw"], str) else row["raw"]
        analysis = analyze_bytes(raw)
        truth = row["label"] == "phishing"
        called = analysis.score >= threshold
        if truth and called:
            tp += 1
        elif truth:
            fn += 1
        elif called:
            fp += 1
        else:
            tn += 1
    precision = tp / (tp + fp) if tp + fp else 0.0
    recall = tp / (tp + fn) if tp + fn else 0.0
    return {
        "pack": pack,
        "messages": len(rows),
        "threshold": threshold,
        "engine": ENGINE,
        "tp": tp, "fp": fp, "fn": fn, "tn": tn,
        "precision": round(precision, 4),
        "recall": round(recall, 4),
        "f1": round(2 * precision * recall / (precision + recall), 4) if precision + recall else 0.0,
    }


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--write", action="store_true", help="write the baseline from this run")
    parser.add_argument("--baseline", default=BASELINE)
    parser.add_argument("--pack", default=PACK)
    args = parser.parse_args()

    current = measure(args.pack)
    if args.write:
        import time
        current["recorded_at"] = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
        current["note"] = ("Committed 300-message gate pack, not the 5,116-message "
                           "held-out split. Re-baselining is a deliberate commit.")
        os.makedirs(os.path.dirname(args.baseline), exist_ok=True)
        with open(args.baseline, "w", encoding="utf-8") as fh:
            json.dump(current, fh, indent=2)
            fh.write("\n")
        print(f"wrote baseline: precision {current['precision']}, recall {current['recall']} "
              f"on {current['messages']} messages (engine {current['engine']})")
        return 0

    if not os.path.exists(args.baseline):
        print(f"error: no baseline at {args.baseline}; run with --write", file=sys.stderr)
        return 2
    with open(args.baseline, "r", encoding="utf-8") as fh:
        baseline = json.load(fh)

    failures = []
    if current["engine"] != baseline.get("engine"):
        print(f"engine fingerprint changed: {baseline.get('engine')} -> {current['engine']} "
              "(re-baselining is a deliberate commit, not an accident)")
    for metric in ("precision", "recall"):
        before = float(baseline.get(metric, 0.0))
        now = float(current[metric])
        state = "ok" if now >= before else "REGRESSED"
        print(f"{metric:<10} baseline {before:.4f}  now {now:.4f}  {state}")
        if now < before:
            failures.append(metric)
    print(f"messages {current['messages']} at threshold {current['threshold']} "
          f"(tp {current['tp']}, fp {current['fp']}, fn {current['fn']}, tn {current['tn']})")
    if failures:
        print(f"nightly regression: {', '.join(failures)} dropped below the committed baseline",
              file=sys.stderr)
        return 1
    print("nightly regression: no drop")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
