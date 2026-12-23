"""Measure what streaming state does to precision and recall.

Input is the committed gate pack: 300 real messages (150 phishing, 150 ham)
drawn from the same public corpora the main benchmark uses, in the order they
were packed. Nothing here is fitted: the three configurations are

1. ``static``    - the shipped batch engine, no memory;
2. ``baseline``  - the batch engine plus the per-domain and per-sender history
   adjustment declared in ``phishscope/stream.py``;
3. ``suppressed`` - the same, plus an analyst who marks a domain benign after
   its first flagged message turns out to be ham, and whose mark then keeps
   suppressing that domain.

The third configuration uses the labels to stand in for the analyst's decision,
which is the one shortcut in this script and the reason its numbers are a
ceiling: a real analyst misses some of those calls. What the labels cannot
flatter is the cost column - every phishing message the analyst's mark
suppressed is counted and reported, because that is the risk of the feature.

Usage:
    python3 scripts/measure_stream.py [--pack tests/fixtures/gate_pack.jsonl.gz]
                                      [--out eval/results/stream_baseline.json]
"""

from __future__ import annotations

import argparse
import gzip
import json
import os
import resource
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from phishscope import scoring                      # noqa: E402
from phishscope.analyzer import analyze_bytes        # noqa: E402
from phishscope.stream import State, Triage, apply_baseline  # noqa: E402


def load_pack(path: str) -> list[dict]:
    opener = gzip.open if path.endswith(".gz") else open
    with opener(path, "rt", encoding="utf-8") as fh:
        return [json.loads(line) for line in fh if line.strip()]


def score_rows(rows: list[dict], verdicts: list[str], threshold: int) -> dict:
    tp = fp = fn = tn = 0
    for row, verdict in zip(rows, verdicts):
        truth = row["label"] == "phishing"
        called = verdict == "malicious"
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
    f1 = 2 * precision * recall / (precision + recall) if precision + recall else 0.0
    return {
        "threshold": threshold,
        "n": len(rows),
        "tp": tp, "fp": fp, "fn": fn, "tn": tn,
        "precision": round(precision, 4),
        "recall": round(recall, 4),
        "f1": round(f1, 4),
        "flagged": tp + fp,
    }


def run_static(rows: list[dict], model: dict | None) -> list[dict]:
    out = []
    for row in rows:
        analysis = analyze_bytes(row["raw"].encode() if isinstance(row["raw"], str) else row["raw"])
        out.append({"analysis": analysis, "verdict": analysis.verdict, "score": analysis.score})
    return out


def run_stream(rows: list[dict], model: dict | None, suppress: bool) -> tuple[list[dict], State]:
    state = State()
    triage = Triage(state=state)
    out = []
    marked: set[str] = set()
    for row in rows:
        raw = row["raw"].encode() if isinstance(row["raw"], str) else row["raw"]
        analysis, verdict = triage.message(raw, sensor="gate-pack")
        record = {
            "analysis": analysis,
            "verdict": verdict.verdict,
            "score": verdict.score,
            "static_score": verdict.static_score,
            "adjustment": verdict.adjustment,
            "suppressed": verdict.suppressed,
            "domain": verdict.baseline.from_domain,
        }
        out.append(record)
        # The analyst's mark: the first flagged message from a domain that is
        # actually ham ends that domain's alerts. Labels stand in for the
        # analyst here; the cost of a wrong mark is counted below.
        if suppress and not verdict.suppressed and verdict.verdict == "malicious" \
                and row["label"] == "ham" and verdict.baseline.from_domain:
            domain = verdict.baseline.from_domain
            if domain not in marked:
                state.mark_benign(domain, "first flagged message from this domain was ham", analyst="measure_stream")
                marked.add(domain)
    return out, state


def summarise(name: str, rows: list[dict], results: list[dict]) -> dict:
    threshold = scoring.load_model()["thresholds"]["malicious"] if scoring.load_model() else 47
    verdicts = [r["verdict"] for r in results]
    summary = {"config": name}
    summary.update(score_rows(rows, verdicts, int(threshold)))
    return summary


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--pack", default="tests/fixtures/gate_pack.jsonl.gz")
    parser.add_argument("--out", default="eval/results/stream_baseline.json")
    args = parser.parse_args()

    rows = load_pack(args.pack)
    model = scoring.load_model()
    started = time.time()

    static_rows = run_static(rows, model)
    baseline_rows, _ = run_stream(rows, model, suppress=False)
    suppressed_rows, state = run_stream(rows, model, suppress=True)

    static = summarise("static (batch engine, no memory)", rows, static_rows)
    baseline = summarise("baseline (per-domain and per-sender history)", rows, baseline_rows)
    suppressed = summarise("baseline + analyst mark per domain", rows, suppressed_rows)

    suppressed_true = [
        row for row, result in zip(rows, suppressed_rows)
        if result["suppressed"]
    ]
    suppressed_phish = sum(1 for row in suppressed_true if row["label"] == "phishing")
    suppressed_ham = len(suppressed_true) - suppressed_phish
    adjusted = sum(1 for a, b in zip(static_rows, baseline_rows) if a["score"] != b["score"])
    changed_verdict = sum(1 for a, b in zip(static_rows, baseline_rows) if a["verdict"] != b["verdict"])

    payload = {
        "measured_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "pack": args.pack,
        "pack_messages": len(rows),
        "pack_labels": {
            "phishing": sum(1 for r in rows if r["label"] == "phishing"),
            "ham": sum(1 for r in rows if r["label"] == "ham"),
        },
        "note": (
            "Committed gate pack of real public messages, not the 5,116-message "
            "held-out split; the headline README numbers are unchanged by this run. "
            "The suppression configuration uses labels to stand in for the analyst, "
            "so its precision is a ceiling; the phishing messages it suppressed are "
            "reported as the cost."
        ),
        "configs": [static, baseline, suppressed],
        "effect": {
            "messages_adjusted": adjusted,
            "verdicts_changed": changed_verdict,
            "suppressions_recorded": len(state.suppressions),
            "messages_suppressed": len(suppressed_true),
            "suppressed_ham": suppressed_ham,
            "suppressed_phishing": suppressed_phish,
        },
        "state": state.stats(),
        "peak_rss_mb": round(resource.getrusage(resource.RUSAGE_SELF).ru_maxrss / 1024, 1),
        "elapsed_s": round(time.time() - started, 1),
    }
    os.makedirs(os.path.dirname(args.out), exist_ok=True)
    with open(args.out, "w", encoding="utf-8") as fh:
        json.dump(payload, fh, indent=2)
        fh.write("\n")

    print(f"{'config':<46} {'prec':>6} {'rec':>6} {'f1':>6} {'fp':>4} {'fn':>4}")
    for row in payload["configs"]:
        print(f"{row['config']:<46} {row['precision']:>6.3f} {row['recall']:>6.3f} "
              f"{row['f1']:>6.3f} {row['fp']:>4} {row['fn']:>4}")
    effect = payload["effect"]
    print(f"\nverdicts changed by history: {effect['verdicts_changed']} of {len(rows)}")
    print(f"messages suppressed: {effect['messages_suppressed']} "
          f"({effect['suppressed_ham']} ham, {effect['suppressed_phishing']} phishing)")
    print(f"peak RSS: {payload['peak_rss_mb']} MB over {len(rows)} messages "
          f"in {payload['elapsed_s']} s")
    print(f"wrote {args.out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
