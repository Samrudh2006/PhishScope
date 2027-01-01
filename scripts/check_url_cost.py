#!/usr/bin/env python3
"""What a link costs, and what that means for a message full of them.

The engine scores every URL it extracts, and a message can carry thousands: a mailing
list footer, a tracking-heavy marketing page, or a message written to be expensive. The
held-out split does not contain such messages - its slowest are 195 KB pages with a
handful of links - so the per-message cost figure says nothing about this case. This
measures it directly, on synthetic messages that differ only in link count.

    python3 scripts/check_url_cost.py           # fail if the committed file is stale (default)
    python3 scripts/check_url_cost.py --write   # regenerate eval/results/url_cost.json

The timings are wall-clock on the machine that ran it, so `--check` does not compare them
to a fresh run: it compares the structure and the per-link rate within a tolerance, and
`tests/test_url_cost.py` re-measures and fails if the rate leaves that band. A number that
had to match to the millisecond would fail on a loaded machine and teach nobody anything.
"""

from __future__ import annotations

import argparse
import json
import os
import statistics
import sys
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from phishscope.analyzer import analyze_bytes  # noqa: E402
from phishscope.eml import MAX_TEXT_CHARS  # noqa: E402

OUT = os.path.join(ROOT, "eval", "results", "url_cost.json")
COUNTS = (100, 500, 1000, 3000, 10000)
TOLERANCE = 3.0
# How far this machine's own speed may sit from the one that wrote the committed figure before
# the comparison stops being a statement about the code. Beyond this the guard cannot judge.
MACHINE_LIMIT = 10.0
CALIBRATION_ITERATIONS = 200_000


def calibrate() -> float:
    """Milliseconds for a fixed pure-Python workload, measured here and now.

    The per-link cost is wall-clock, so it moves with the machine and with the load on it. On a
    shared CI runner it moved by 3x and the guard called that a regression in the code, which is
    the guard measuring the runner. This workload has no I/O, no imports and no allocation; it
    tracks interpreter speed, which is the part of the ratio that is not about the engine.
    """
    def once() -> float:
        started = time.perf_counter()
        total = 0
        for i in range(CALIBRATION_ITERATIONS):
            total = (total + (i * 3) % 7) % 1000003
        elapsed = (time.perf_counter() - started) * 1000
        if total < 0:  # unreachable; keeps the loop's result live
            raise AssertionError(total)
        return elapsed

    return round(statistics.median(once() for _ in range(3)), 3)


def message(links: int) -> bytes:
    body = b"".join(b"<a href='http://evil%d.example/path/%d'>click</a>" % (i, i)
                    for i in range(links))
    return b"Content-Type: text/html\r\nSubject: links\r\n\r\n" + body


def measure() -> dict:
    calibration = calibrate()
    rows = []
    for links in COUNTS:
        raw = message(links)
        timings = []
        for _ in range(3):
            started = time.perf_counter()
            analysis = analyze_bytes(raw, source="url-cost")
            timings.append((time.perf_counter() - started) * 1000)
        rows.append({
            "links_in_message": links,
            "analysed_urls": len(analysis.urls),
            "bytes": len(raw),
            "median_ms": round(statistics.median(timings), 1),
            "ms_per_link": round(statistics.median(timings) / max(1, len(analysis.urls)), 3),
        })
    rates = [row["ms_per_link"] for row in rows]
    # The body is read up to MAX_TEXT_CHARS per part. Past that the message is partly
    # unread, and the number of links that survive says how much: it is a limit of the
    # tool, so it is measured rather than described.
    over = next((row for row in rows if row["links_in_message"] > row["analysed_urls"]), None)
    median_rate = round(statistics.median(rates), 3)
    max_rate = round(max(rates), 3)
    return {
        "body_cap_chars": MAX_TEXT_CHARS,
        "body_cap_measured": ({"links_in_message": over["links_in_message"],
                               "analysed_urls": over["analysed_urls"],
                               "links_not_read": over["links_in_message"] - over["analysed_urls"]}
                              if over else None),
        "what": "wall-clock milliseconds for one message, varying only the number of links",
        "runtime": "CPython, on the machine that ran it",
        "source": "scripts/check_url_cost.py",
        "rows": rows,
        "ms_per_link_median": median_rate,
        "ms_per_link_max": max_rate,
        # The raw figure above is wall-clock on one machine. These two carry the machine with it,
        # so the comparison below can be about the code rather than about the runner.
        "calibration_ms": calibration,
        "ms_per_link_per_calibration": round(median_rate / calibration, 6),
        "ms_per_link_max_per_calibration": round(max_rate / calibration, 6),
        "tolerance_factor": TOLERANCE,
        "machine_limit": MACHINE_LIMIT,
        "caveat": ("Cost grows with the number of links, not with the message's size alone. "
                   "A message carrying 10,000 links is not in the held-out split and would "
                   "cost several seconds under WebAssembly in the browser tab."),
    }


def main(argv=None) -> int:
    parser = argparse.ArgumentParser()
    # Checking is the default and writing needs a flag, for the same reason as
    # check_engine_speed.py: check_all runs guards with no arguments, and a guard that
    # regenerates its own input by default can never fail.
    parser.add_argument("--write", action="store_true",
                        help="regenerate eval/results/url_cost.json")
    parser.add_argument("--check", action="store_true",
                        help="the default: fail when the committed file has drifted")
    args = parser.parse_args(argv)

    fresh = measure()
    if not args.write:
        if not os.path.exists(OUT):
            print(f"{OUT} is missing: run scripts/check_url_cost.py --write")
            return 1
        with open(OUT, encoding="utf-8") as fh:
            committed = json.load(fh)
        if [r["links_in_message"] for r in committed["rows"]] != list(COUNTS):
            print("eval/results/url_cost.json was measured on a different set of link counts")
            return 1
        # Compare the committed figure to the fresh one in both directions, and require
        # the committed file to be internally consistent: a tampered maximum that is
        # smaller than its own median is a file nothing measured, whatever the ratio says.
        if committed["ms_per_link_max"] < committed["ms_per_link_median"]:
            print(f"eval/results/url_cost.json is inconsistent: max "
                  f"{committed['ms_per_link_max']} ms is below its median "
                  f"{committed['ms_per_link_median']} ms")
            return 1
        # Compare normalised, not raw. A raw comparison against a figure measured on another
        # machine reports the machine: it failed on a 3.10 CI runner at 0.484 ms against 0.163 ms
        # while passing on 3.11 and 3.12, which says nothing about the engine.
        for key in ("calibration_ms", "ms_per_link_per_calibration",
                    "ms_per_link_max_per_calibration"):
            if not committed.get(key):
                print(f"cannot judge: eval/results/url_cost.json carries no {key}, so the committed "
                      f"per-link cost cannot be separated from the machine that measured it. "
                      f"Regenerate it: scripts/check_url_cost.py --write")
                return 3
        now_calibration = fresh["calibration_ms"]
        was_calibration = committed["calibration_ms"]
        if now_calibration > was_calibration * MACHINE_LIMIT:
            print(f"cannot judge on this machine: the calibration workload took "
                  f"{now_calibration} ms against {was_calibration} ms when the file was written, "
                  f"{now_calibration / was_calibration:.1f}x slower. The normalised comparison "
                  f"assumes the two are within {MACHINE_LIMIT}x.")
            return 3
        worst = max(fresh["ms_per_link_max_per_calibration"],
                    committed["ms_per_link_max_per_calibration"])
        best = min(fresh["ms_per_link_per_calibration"],
                   committed["ms_per_link_per_calibration"])
        raw = (f"raw committed {committed['ms_per_link_median']} ms, now "
               f"{fresh['ms_per_link_median']} ms; calibration {was_calibration} ms vs "
               f"{now_calibration} ms")
        if best > 0 and worst / best > TOLERANCE:
            print(f"the per-link cost moved by more than {TOLERANCE}x since it was committed, "
                  f"after normalising for the machine: committed "
                  f"{committed['ms_per_link_per_calibration']} and now "
                  f"{fresh['ms_per_link_per_calibration']} ms per link per ms of calibration. "
                  f"({raw})")
            return 1
        print(f"ok  per-link cost within {TOLERANCE}x of the committed figure, normalised: "
              f"committed {committed['ms_per_link_per_calibration']}, now "
              f"{fresh['ms_per_link_per_calibration']} ms per link per ms of calibration "
              f"({raw})")
        return 0

    with open(OUT, "w", encoding="utf-8") as fh:
        json.dump(fresh, fh, indent=2)
        fh.write("\n")
    for row in fresh["rows"]:
        print(f"{row['links_in_message']:6d} links -> {row['analysed_urls']:6d} analysed, "
              f"{row['median_ms']:9.1f} ms, {row['ms_per_link']:.3f} ms/link")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
