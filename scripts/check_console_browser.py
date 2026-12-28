#!/usr/bin/env python3
"""The one claim this repository makes that a clone cannot regenerate: the demo ran.

Everything else here is a measurement a script repeats. "It runs in your browser with no
install, no account and no key" is not: it was verified once, in a real Chrome tab, and
what makes that trustworthy is the record of it plus the part that can be checked - the
verdict and score the browser showed must be the verdict and score this engine produces
from the same committed sample message.

So this checks the record, not the browser:
  - the sample it names exists and analyses, in this clone, to the verdict and score the
    record says the browser showed;
  - the engine version in the record is the engine in this clone;
  - the record carries the date, the URL and the analysis time it took.

    python3 scripts/check_console_browser.py
"""

from __future__ import annotations

import json
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from phishscope.analyzer import analyze_bytes  # noqa: E402
from phishscope.analyzer import __version__ as engine_version  # noqa: E402

RECORD = os.path.join(ROOT, "eval", "results", "console_browser.json")


def main() -> int:
    if not os.path.exists(RECORD):
        print("eval/results/console_browser.json is missing: the browser claim has no record")
        return 1
    with open(RECORD, encoding="utf-8") as fh:
        record = json.load(fh)

    problems = []
    for field in ("checked_on", "url", "browser", "sample", "verdict", "score",
                  "analysis_ms", "engine_ready_ms", "engine_version"):
        if field not in record:
            problems.append(f"the record has no {field}")

    sample_path = os.path.join(ROOT, record.get("sample", ""))
    if not os.path.exists(sample_path):
        problems.append(f"the sample the record names is not in the repository: {record.get('sample')}")
    else:
        with open(sample_path, "rb") as fh:
            analysis = analyze_bytes(fh.read(), source=record["sample"])
        if analysis.verdict != record.get("verdict"):
            problems.append(f"the browser showed {record.get('verdict')!r} and this engine says "
                            f"{analysis.verdict!r} for the same message")
        if analysis.score != record.get("score"):
            problems.append(f"the browser showed {record.get('score')} and this engine says "
                            f"{analysis.score} for the same message")

    if record.get("engine_version") != engine_version:
        problems.append(f"the record was taken on engine {record.get('engine_version')}, "
                        f"this clone is {engine_version}")

    if problems:
        for problem in problems:
            print(f"FAIL {problem}", file=sys.stderr)
        return 1
    print(f"ok  the browser record matches this engine: {record['sample']} -> "
          f"{record['verdict']} {record['score']}, analysed in {record['analysis_ms']} ms in the tab")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
