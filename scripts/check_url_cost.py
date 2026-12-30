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


def message(links: int) -> bytes:
    body = b"".join(b"<a href='http://evil%d.example/path/%d'>click</a>" % (i, i)
                    for i in range(links))
    return b"Content-Type: text/html\r\nSubject: links\r\n\r\n" + body


def measure() -> dict:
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
        "ms_per_link_median": round(statistics.median(rates), 3),
        "ms_per_link_max": round(max(rates), 3),
        "tolerance_factor": TOLERANCE,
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
        worst = max(fresh["ms_per_link_max"], committed["ms_per_link_max"])
        best = min(fresh["ms_per_link_median"], committed["ms_per_link_median"])
        if best > 0 and worst / best > TOLERANCE:
            print(f"the per-link cost moved by more than {TOLERANCE}x since it was committed: "
                  f"committed {committed['ms_per_link_median']} ms, now {fresh['ms_per_link_median']} ms")
            return 1
        print(f"ok  per-link cost within {TOLERANCE}x of the committed figure: "
              f"committed {committed['ms_per_link_median']} ms, now {fresh['ms_per_link_median']} ms")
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
