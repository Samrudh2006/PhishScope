#!/usr/bin/env python3
"""Record how many tests the suite collects, at build time.

The page states a test count. A typed number goes stale the moment a test is added or
removed, so the count is collected here and written to eval/results/test_count.json,
which the page guard compares against.

    python3 scripts/test_count.py
"""

from __future__ import annotations

import datetime
import json
import os
import re
import subprocess
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
OUT = os.path.join(ROOT, "eval", "results", "test_count.json")


def main() -> int:
    out = subprocess.run([sys.executable, "-m", "pytest", "--collect-only"],
                         cwd=ROOT, capture_output=True, text=True)
    match = (re.search(r"(\d+) tests? collected", out.stdout)
             or re.search(r"collected (\d+) items", out.stdout))
    if not match:
        raise SystemExit(f"could not read a test count from pytest: {out.stdout[-300:]}")
    record = {
        "count": int(match.group(1)),
        "collected_at": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "command": "python -m pytest --collect-only",
    }
    json.dump(record, open(OUT, "w"), indent=2)
    open(OUT, "a").write("\n")
    print(f"collected {record['count']} tests -> {os.path.relpath(OUT, ROOT)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
