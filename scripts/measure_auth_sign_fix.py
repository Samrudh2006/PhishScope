"""What locking the sign of an innocence code does, on the committed gate pack.

``dmarc_pass`` carries -14 points: "this message authenticated". Its fitted weight
was -0.75, and a contribution is ``weight * points``, so the two negatives made it
add +10.5 toward malicious. ``scripts/fit_weights.py`` now pins the weight of every
negative-points code to zero or above, so a code that argues for innocence can
only argue for innocence.

This measures the change on the same 300 committed messages, with the previous
weights read straight out of git, so both sides are the same corpus and the same
engine:

  * how many messages carried an inverted contribution before, and how many of
    them change verdict;
  * the precision, recall and verdict counts before and after.

    python3 scripts/measure_auth_sign_fix.py
    python3 scripts/measure_auth_sign_fix.py --before HEAD:phishscope/weights.json
"""

from __future__ import annotations

import argparse
import gzip
import json
import os
import subprocess
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from phishscope import scoring
from phishscope.analyzer import analyze_bytes
from phishscope.evaluate import flag_threshold

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PACK = os.path.join(ROOT, "tests", "fixtures", "gate_pack.jsonl.gz")


def load_pack() -> list[dict]:
    with gzip.open(PACK, "rt", encoding="utf-8") as fh:
        return [json.loads(line) for line in fh if line.strip()]


def weights_from(spec: str) -> dict:
    if os.path.exists(spec):
        with open(spec, encoding="utf-8") as fh:
            return json.load(fh)
    raw = subprocess.run(["git", "show", spec], cwd=ROOT, capture_output=True, text=True, check=True).stdout
    return json.loads(raw)


def analyse(rows: list[dict], model: dict) -> list[dict]:
    original = scoring.load_model
    scoring.load_model = lambda path=None: model
    try:
        out = []
        for row in rows:
            raw = row["raw"].encode() if isinstance(row["raw"], str) else row["raw"]
            analysis = analyze_bytes(raw)
            inverted = [f for f in analysis.findings if f.points < 0 and f.contribution > 0]
            out.append(
                {
                    "label": row["label"],
                    "score": analysis.score,
                    "verdict": analysis.verdict,
                    "inverted_points": round(sum(f.contribution for f in inverted), 3),
                    "inverted_codes": sorted({f.code for f in inverted}),
                }
            )
        return out
    finally:
        scoring.load_model = original


def summarise(rows: list[dict], threshold: int) -> dict:
    tp = fp = tn = fn = 0
    counts = {"malicious": 0, "suspicious": 0, "benign": 0}
    for row in rows:
        truth = row["label"] == "phishing"
        called = row["score"] >= threshold
        counts[row["verdict"]] = counts.get(row["verdict"], 0) + 1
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
        "tp": tp, "fp": fp, "tn": tn, "fn": fn,
        "precision": round(precision, 4), "recall": round(recall, 4),
        "f1": round(2 * precision * recall / (precision + recall), 4) if precision + recall else 0.0,
        "verdicts": counts,
    }


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--before", default="HEAD:phishscope/weights.json")
    # the constrained refit is committed next to the measurement so the run is
    # reproducible without regenerating the corpus: the shipped weights are still
    # the unconstrained ones (DECISIONS.md PS-34)
    parser.add_argument("--after", default="eval/results/weights_sign_locked.json")
    parser.add_argument("--out", default="eval/results/auth_sign_fix.json")
    args = parser.parse_args()

    rows = load_pack()
    before_model = weights_from(args.before)
    after_model = weights_from(args.after)
    before = analyse(rows, before_model)
    after = analyse(rows, after_model)
    t_before = flag_threshold(before_model["thresholds"])
    t_after = flag_threshold(after_model["thresholds"])

    carried = [i for i, row in enumerate(before) if row["inverted_points"] > 0]
    flipped = [
        i for i in carried
        if (before[i]["score"] >= t_before) != (after[i]["score"] >= t_after)
    ]
    payload = {
        "pack": os.path.relpath(PACK, ROOT),
        "messages": len(rows),
        "before_threshold": t_before,
        "after_threshold": t_after,
        "before": summarise(before, t_before),
        "after": summarise(after, t_after),
        "inverted_before": {
            "messages": len(carried),
            "codes": sorted({code for i in carried for code in before[i]["inverted_codes"]}),
            "points": round(sum(before[i]["inverted_points"] for i in carried), 1),
        },
        "inverted_after": {
            "messages": sum(1 for row in after if row["inverted_points"] > 0),
        },
        "changed_verdict_among_inverted": len(flipped),
        "changed_verdict_total": sum(
            1 for b, a in zip(before, after)
            if (b["score"] >= t_before) != (a["score"] >= t_after)
        ),
    }
    os.makedirs(os.path.dirname(os.path.join(ROOT, args.out)), exist_ok=True)
    with open(os.path.join(ROOT, args.out), "w", encoding="utf-8") as fh:
        json.dump(payload, fh, indent=2, sort_keys=True)
        fh.write("\n")
    print(json.dumps(payload, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
