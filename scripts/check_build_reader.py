"""Ask the page what build it is, the way a reader does.

The stamp test compares build.json with the page's bytes, and check_live compares the served
bytes with the commit. Neither can see what the page's script *renders*: a page whose script
reads a key the record does not carry renders "build generated undefined, undefined files
hashed" while every byte-level check passes. That is not hypothetical - it is what a sibling
project served for its first hour.

So this runs tools/build_reader_check.js, which loads the page's own script against a stub DOM
with a fetch serving this repository's files, settles the promises, and requires that nothing
renders undefined, NaN or [object Object] and that the commit build.json names appears in the
text.

    python3 scripts/check_build_reader.py

Exit 0 clean, 1 a defect on the page, 3 when it cannot see - no node, no page script, or no
build record - because a check that cannot run has not passed.
"""

from __future__ import annotations

import os
import shutil
import subprocess
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SCRIPT = os.path.join(ROOT, "tools", "build_reader_check.js")


def main() -> int:
    node = shutil.which("node")
    if node is None:
        print("check_build_reader: node is not installed here, so the page's rendered build line "
              "is unverified. This is exit 3, not a pass.", file=sys.stderr)
        return 3
    if not os.path.exists(SCRIPT):
        print("check_build_reader: tools/build_reader_check.js is missing. This is exit 3, not a "
              "pass.", file=sys.stderr)
        return 3
    result = subprocess.run([node, SCRIPT], cwd=ROOT, capture_output=True, text=True)
    out = (result.stdout or "") + (result.stderr or "")
    print(out.strip())
    if result.returncode == 0:
        # State how many things were examined: a guard that prints a verdict without a count
        # cannot be told apart from one that looked at nothing.
        import json
        try:
            record = json.load(open(os.path.join(ROOT, "docs", "build.json"), encoding="utf-8"))
            hashed = len(record.get("files") or {})
        except (OSError, ValueError):
            hashed = 0
        print("check_build_reader: 1 page script read against a record naming 1 commit and "
              "%d hashed files" % hashed)
        return 0
    if result.returncode == 3:
        return 3
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
