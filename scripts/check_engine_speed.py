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
CAPTURE = os.path.join(ROOT, "eval", "results", "replay_timings.json")
TIMING = os.path.join(ROOT, "eval", "results", "score_timing.json")
OUT = os.path.join(ROOT, "eval", "results", "engine_speed.json")


def held_out_cost(timing_path: str) -> dict:
    """What a message costs across the whole held-out split, not the demo capture.

    The timing used to live as a column in predictions_test.csv, which made that file
    different on every run: wall clock from one machine is not reproducible, and a
    committed file whose diff is noise teaches a reader to ignore its diff. It lives here
    instead, in a file that names its runtime and its run count, and the predictions file
    is reproducible from a clone again.
    """
    if not os.path.exists(timing_path):
        raise SystemExit("eval/results/score_timing.json is missing: run scripts/report_eval.py")
    with open(timing_path, encoding="utf-8") as fh:
        timing = json.load(fh)
    for field in ("n", "median_ms", "p95_ms", "p99_ms", "max_ms"):
        if field not in timing:
            raise SystemExit("score_timing.json has no %s" % field)
    return {
        "source": "eval/results/score_timing.json",
        "what": timing.get("what"),
        "runtime": timing.get("runtime"),
        "runs": timing.get("runs"),
        "n": timing["n"],
        "median_ms": timing["median_ms"],
        "p95_ms": timing["p95_ms"],
        "p99_ms": timing["p99_ms"],
        "max_ms": timing["max_ms"],
        "slowest_tail_ratio": round(timing["p95_ms"] / timing["median_ms"], 1) if timing["median_ms"] else None,
    }


def summarise(timings_path: str) -> dict:
    """The capture's timings, from the record built beside it.

    Not from the capture itself: a capture that embeds elapsed_ms differs on every run, which is
    why it carries none since 2 January. This check kept passing by reading a stale copy that still
    had them, and the first regeneration crashed it with a KeyError. The timings are their own
    record now - same 92 messages, same per-message numbers, written by the build that made the
    capture.
    """
    with open(timings_path, encoding="utf-8") as fh:
        capture = json.load(fh)
    items = capture["items"]
    timings = sorted(float(item["elapsed_ms"]) for item in items)
    if not timings:
        raise SystemExit("the replay timings record holds no timings")
    by_verdict: dict[str, int] = {}
    for item in items:
        by_verdict[item["verdict"]] = by_verdict.get(item["verdict"], 0) + 1
    return {
        "source": "eval/results/replay_timings.json",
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
        "held_out": held_out_cost(TIMING),
    }


def main(argv=None) -> int:
    parser = argparse.ArgumentParser()
    # Checking is the default, and writing needs a flag. check_all runs every check_*.py
    # with no arguments, so a script that regenerated its own input by default could never
    # fail there: it would overwrite the committed file with whatever it just measured and
    # then agree with itself.
    parser.add_argument("--write", action="store_true",
                        help="regenerate eval/results/engine_speed.json from the sources")
    parser.add_argument("--check", action="store_true",
                        help="the default: fail when the committed file has drifted")
    args = parser.parse_args(argv)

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
