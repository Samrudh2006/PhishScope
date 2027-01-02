#!/usr/bin/env python3
"""What one scan costs in the console's Python runtime, and what it costs natively.

The console runs the engine in this tab through Pyodide, and the only figure the repository had
for that was a caveat: "WebAssembly in the browser is slower than this; this is a floor, not the
console's speed." A caveat with no number invites the reader to assume the worst, so this file
holds two points measured the same way on the same bytes - the smallest message the engine looks
at and the 200 KB body cap - and the line between them.

Two things this check does and one it does not:

  * it verifies the record's own arithmetic: the ratios, the slope and the intercept all follow
    from the medians in the file, so a hand edit to one number is caught;
  * it verifies the same-bytes claim by hashing the messages the record names;
  * it does NOT re-time anything by default. A timing check in CI fails on a slow runner and
    teaches nothing, so re-timing is the separate --remeasure path, run deliberately on the box
    the numbers describe.

    python3 scripts/measure_scan_speed.py --check       # arithmetic and same-bytes, no timing
    python3 scripts/measure_scan_speed.py --remeasure   # re-time the native column and rewrite
    python3 scripts/measure_scan_speed.py               # print the record's summary

The browser column cannot be produced here: it needs a browser. Its method is in the record and
its raw twenty samples are in the record, so anyone with a browser can repeat it and compare.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import platform
import statistics
import sys
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
RECORD = os.path.join(ROOT, "eval", "results", "console_scan_speed.json")
SAMPLE = os.path.join(ROOT, "docs", "samples", "huntington-bank-phish.eml")
CAP = 200000
FILLER = b"Lorem ipsum dolor sit amet, consectetur adipiscing elit, sed do eiusmod tempor. "
TOLERANCE_MS = 0.15  # arithmetic in the record is rounded to two decimals


def padded(base: bytes) -> bytes:
    """The 200 KB point's message: the sample plus one filler line, repeated and sliced."""
    n = (CAP - len(base)) // len(FILLER) + 1
    return (base + FILLER * n)[:CAP]


def load() -> dict:
    with open(RECORD, encoding="utf-8") as fh:
        return json.load(fh)


def summary(record: dict) -> str:
    fit = record["fit"]
    lines = []
    for point in record["points"]:
        lines.append(
            "%d bytes: browser %.2f ms, native %.2f ms, %.2fx"
            % (point["bytes"], point["browser"]["median_ms"], point["native"]["median_ms"],
               point["ratio_of_medians"]))
    lines.append(
        "fit: browser %.2f ms + %.4f ms/KB, native %.2f ms + %.4f ms/KB, marginal ratio %.2fx"
        % (fit["browser_fixed_ms"], fit["browser_ms_per_kb"], fit["native_fixed_ms"],
           fit["native_ms_per_kb"], fit["marginal_ratio"]))
    return "\n".join(lines)


def problems(record: dict) -> list[str]:
    out = []
    base = open(SAMPLE, "rb").read()
    want = {len(base): base, CAP: padded(base)}
    for point in record["points"]:
        size = point["bytes"]
        if size not in want:
            out.append("a point at %d bytes has no message this script can rebuild" % size)
            continue
        got = hashlib.sha256(want[size]).hexdigest()
        if got != point["sha256"]:
            out.append("%d bytes: the message hashes %s, the record says %s - the same-bytes claim "
                       "is false, so the two timings describe different messages"
                       % (size, got[:16], str(point["sha256"])[:16]))
        for side in ("browser", "native"):
            t = point[side]
            if len(t.get("all_ms") or []) != t["n"]:
                out.append("%d bytes: %s says n=%d but lists %d samples"
                           % (size, side, t["n"], len(t.get("all_ms") or [])))
            for field in ("median_ms", "mean_ms", "min_ms", "p95_ms", "max_ms"):
                if not (t["min_ms"] - TOLERANCE_MS <= t[field] <= t["max_ms"] + TOLERANCE_MS):
                    out.append("%d bytes: %s %s is outside its own min..max" % (size, side, field))
        want_ratio = round(point["browser"]["median_ms"] / point["native"]["median_ms"], 2)
        if abs(want_ratio - point["ratio_of_medians"]) > 0.01:
            out.append("%d bytes: the ratio says %.2f, the medians give %.2f"
                       % (size, point["ratio_of_medians"], want_ratio))
        natives = [point["native"]["median_ms"]] + [r["median_ms"] for r in point.get("native_earlier_runs", [])]
        want_range = [round(point["browser"]["median_ms"] / max(natives), 2),
                      round(point["browser"]["median_ms"] / min(natives), 2)]
        if point.get("ratio_range") != want_range:
            out.append("%d bytes: the ratio range says %s, the runs give %s - a range that does not "
                       "follow from the medians is a claim about stability nobody measured"
                       % (size, point.get("ratio_range"), want_range))

    small, big = record["points"]
    for side in ("browser", "native"):
        slope = (big[side]["median_ms"] - small[side]["median_ms"]) / (big["bytes"] - small["bytes"])
        intercept = small[side]["median_ms"] - slope * small["bytes"]
        fit = record["fit"]
        if abs(slope * 1000 - fit["%s_ms_per_kb" % side]) > 0.001:
            out.append("fit: %s slope is %.4f ms/KB, the record says %.4f"
                       % (side, slope * 1000, fit["%s_ms_per_kb" % side]))
        if abs(intercept - fit["%s_fixed_ms" % side]) > 0.01:
            out.append("fit: %s intercept is %.2f ms, the record says %.2f"
                       % (side, intercept, fit["%s_fixed_ms" % side]))
    want_marginal = round(record["fit"]["browser_ms_per_kb"] / record["fit"]["native_ms_per_kb"], 2)
    if abs(want_marginal - record["fit"]["marginal_ratio"]) > 0.01:
        out.append("fit: the marginal ratio says %.2f, the slopes give %.2f"
                   % (record["fit"]["marginal_ratio"], want_marginal))
    for field in ("native_environment", "instability"):
        if not record.get(field):
            out.append("the record has no %s block: a native column that moves between runs has to "
                       "say where it was taken and what moved it" % field)
    if not record["instability"].get("which_half_is_stable"):
        out.append("the record does not say which half of the measurement is the stable one, so a "
                   "reader cannot tell which figure limits the precision")
    return out


def remeasure(record: dict, runs: int = 20) -> dict:
    from phishscope import analyzer

    base = open(SAMPLE, "rb").read()
    want = {len(base): base, CAP: padded(base)}
    for point in record["points"]:
        raw = want[point["bytes"]]
        for _ in range(3):
            analyzer.analyze_bytes(raw)
        times = []
        for _ in range(runs):
            start = time.perf_counter()
            analyzer.analyze_bytes(raw)
            times.append((time.perf_counter() - start) * 1000)
        ordered = sorted(times)
        point["native"] = {
            "n": runs,
            "median_ms": round(statistics.median(ordered), 2),
            "mean_ms": round(statistics.mean(ordered), 2),
            "min_ms": round(ordered[0], 2),
            "p95_ms": round(ordered[int(0.95 * runs) - 1], 2),
            "max_ms": round(ordered[-1], 2),
            "all_ms": [round(x, 2) for x in times],
            "runtime": "CPython %d.%d.%d" % sys.version_info[:3],
        }
        point["ratio_of_medians"] = round(point["browser"]["median_ms"] / point["native"]["median_ms"], 2)

    record["native_environment"] = {
        "runtime": "CPython %d.%d.%d" % sys.version_info[:3],
        "platform": platform.platform(),
        "machine": platform.machine(),
        "cpus": os.cpu_count(),
        "what": "the same box that builds the capture and runs the guard suite, shared with other "
                "work; not a dedicated benchmark machine, which is why the native column is the "
                "uncertain one",
    }
    small, big = record["points"]
    fit = record["fit"]
    for side in ("browser", "native"):
        slope = (big[side]["median_ms"] - small[side]["median_ms"]) / (big["bytes"] - small["bytes"])
        fit["%s_ms_per_kb" % side] = round(slope * 1000, 4)
        fit["%s_fixed_ms" % side] = round(small[side]["median_ms"] - slope * small["bytes"], 2)
    fit["marginal_ratio"] = round(fit["browser_ms_per_kb"] / fit["native_ms_per_kb"], 2)
    return record


def main(argv=None) -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--check", action="store_true")
    parser.add_argument("--remeasure", action="store_true")
    args = parser.parse_args(argv)

    record = load()
    if args.remeasure:
        record = remeasure(record)
        with open(RECORD, "w", encoding="utf-8") as fh:
            fh.write(json.dumps(record, indent=1, ensure_ascii=False) + "\n")
        print("re-timed the native column and rewrote %s" % os.path.relpath(RECORD, ROOT))
        print(summary(record))
        return 0
    if args.check:
        bad = problems(record)
        for line in bad:
            print("PROBLEM " + line)
        if bad:
            return 1
        print("ok  console_scan_speed: 2 point(s), same bytes on both sides, every ratio and the "
              "two-point fit follow from the medians in the file; the browser column is a recorded "
              "measurement and is not re-timed here")
        return 0
    print(summary(record))
    return 0


if __name__ == "__main__":
    sys.exit(main())
