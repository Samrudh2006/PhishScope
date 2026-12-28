#!/usr/bin/env python3
"""What the engine costs per message, from the timing it records on every run.

`phishscope/analyzer.py` times itself with ``perf_counter`` around the whole analysis
and stores the result on the analysis object, so every message that has ever been
scored carries its own cost. The replay capture committed for the console holds 92
real messages with those timings, and nothing has ever read them: the page says the
console runs the engine in your browser and never says what that costs.

    python3 scripts/check_engine_speed.py            # fail if the file is stale (the default)
    python3 scripts/check_engine_speed.py --write    # regenerate eval/results/engine_speed.json

The number is CPython on the machine that built the capture. The browser runs the same
engine under WebAssembly, which is slower, so this is a floor and the page says so.
"""

from __future__ import annotations

import argparse
import csv
import json
import os
import statistics
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
CAPTURE = os.path.join(ROOT, "web", "static", "data", "replay.json")
PREDICTIONS = os.path.join(ROOT, "eval", "results", "predictions_test.csv")
OUT = os.path.join(ROOT, "eval", "results", "engine_speed.json")


def held_out_cost(predictions_path: str) -> dict:
    """What a message costs across the whole held-out split, not the demo capture.

    The capture is 92 messages chosen to show the console off. The evaluator writes one
    row per held-out message to predictions_test.csv, timing included, and that file is
    committed: the score cache it comes from is 13 MB and gitignored, so a figure derived
    from the cache could not be reproduced from a clone. A median alone would hide the
    tail a triage queue actually feels, so the percentiles are reported together.
    """
    timings: list[float] = []
    with open(predictions_path, encoding="utf-8", newline="") as fh:
        for row in csv.DictReader(fh):
            if row.get("verdict") != "error":
                timings.append(float(row.get("elapsed_ms") or 0.0))
    if not timings:
        raise SystemExit("predictions_test.csv holds no timed rows")
    timings.sort()

    def at(q: float) -> float:
        return round(timings[min(len(timings) - 1, int(round(q * (len(timings) - 1))))], 2)

    return {
        "source": "eval/results/predictions_test.csv",
        "what": "wall-clock milliseconds per message on the held-out split",
        "n": len(timings),
        "median_ms": round(statistics.median(timings), 2),
        "p95_ms": at(0.95),
        "p99_ms": at(0.99),
        "max_ms": round(timings[-1], 2),
        "slowest_tail_ratio": round(at(0.95) / statistics.median(timings), 1) if statistics.median(timings) else None,
    }


def summarise(capture_path: str) -> dict:
    with open(capture_path, encoding="utf-8") as fh:
        capture = json.load(fh)
    items = capture["items"]
    timings = sorted(float(item["elapsed_ms"]) for item in items)
    if not timings:
        raise SystemExit("the replay capture holds no timings")
    by_verdict: dict[str, int] = {}
    for item in items:
        by_verdict[item["verdict"]] = by_verdict.get(item["verdict"], 0) + 1
    return {
        "source": "web/static/data/replay.json",
        "what": "wall-clock milliseconds for one message, timed inside phishscope.analyzer",
        "runtime": "CPython, on the machine that built the capture",
        "engine_version": capture.get("engine_version"),
        "n": len(timings),
        "median_ms": round(statistics.median(timings), 2),
        "p95_ms": round(timings[min(len(timings) - 1, int(round(0.95 * (len(timings) - 1))))], 2),
        "max_ms": round(timings[-1], 2),
        "mean_ms": round(statistics.fmean(timings), 2),
        "total_ms": round(sum(timings), 2),
        "by_verdict": by_verdict,
        "caveat": "WebAssembly in the browser is slower than this; this is a floor, not the console's speed.",
        "held_out": held_out_cost(PREDICTIONS),
    }


def main() -> int:
    parser = argparse.ArgumentParser()
    # Checking is the default, and writing needs a flag. check_all runs every check_*.py
    # with no arguments, so a script that regenerated its own input by default could never
    # fail there: it would overwrite the committed file with whatever it just measured and
    # then agree with itself.
    parser.add_argument("--write", action="store_true",
                        help="regenerate eval/results/engine_speed.json from the sources")
    parser.add_argument("--check", action="store_true",
                        help="the default: fail when the committed file has drifted")
    args = parser.parse_args()

    summary = summarise(CAPTURE)
    if not args.write:
        if not os.path.exists(OUT):
            print(f"{OUT} is missing: run scripts/check_engine_speed.py")
            return 1
        with open(OUT, encoding="utf-8") as fh:
            committed = json.load(fh)
        if committed != summary:
            print("eval/results/engine_speed.json does not match the committed capture; "
                  "run scripts/check_engine_speed.py --write")
            return 1
        held = summary["held_out"]
        print(f"ok  engine speed matches the capture: median {summary['median_ms']} ms, "
              f"p95 {summary['p95_ms']} ms over {summary['n']} messages; held-out split "
              f"median {held['median_ms']} ms, p95 {held['p95_ms']} ms over {held['n']:,}")
        return 0

    with open(OUT, "w", encoding="utf-8") as fh:
        json.dump(summary, fh, indent=2)
        fh.write("\n")
    held = summary["held_out"]
    print(f"held-out: n={held['n']} median={held['median_ms']} ms p95={held['p95_ms']} ms "
          f"p99={held['p99_ms']} ms max={held['max_ms']} ms")
    print(f"n={summary['n']} median={summary['median_ms']} ms p95={summary['p95_ms']} ms "
          f"max={summary['max_ms']} ms total={summary['total_ms']} ms "
          f"({summary['runtime']})")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
