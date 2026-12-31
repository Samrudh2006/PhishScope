#!/usr/bin/env python3
"""Write docs/EXTERNAL.md's slice table from eval/results/slice_transfer.json.

This is the one measurement on that page whose inputs are fetched, so it is the one most
likely to be quoted from a run nobody can repeat - and it was: it said 46.5/36.5 for a
day after the model moved to 49.5/39.5. check_slice_numbers recomputes every cell, but a
check can only tell you the table is wrong. This writes the right one, so a refit does
not end with someone editing a table by hand at midnight.

    python3 scripts/render_slice_table.py --write    # rewrite the table
    python3 scripts/render_slice_table.py            # check (the default, run by check_all)

The row format is imported from check_slice_numbers rather than copied: a generator and
a guard that each decide how to round a recall will eventually disagree, and then one of
them is wrong and nobody knows which. The prose around the table stays hand-written.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "scripts"))

from check_slice_numbers import row  # noqa: E402

PAGE = os.path.join(ROOT, "docs", "EXTERNAL.md")
RESULTS = os.path.join(ROOT, "eval", "results", "slice_transfer.json")

TABLE = re.compile(r"\| slice \| phishing scored \|.*?\| excluded slice[^\n]*", re.S)


def _field(node: dict, key: str, where: str):
    if key not in node:
        raise SystemExit("render_slice_table: %s has no %r - nothing was written" % (where, key))
    return node[key]


def build_table() -> str:
    with open(RESULTS, encoding="utf-8") as fh:
        data = json.load(fh)
    line = _field(_field(data, "thresholds", "slice_transfer.json"), "malicious", "slice_transfer.json")
    packed = _field(_field(data, "packed_slice", "slice_transfer.json"), "at_line", "slice_transfer.json")
    excluded = _field(_field(data, "excluded_slice", "slice_transfer.json"), "at_line", "slice_transfer.json")
    # The tail is defined at a commit in the corpus repository, not in this one, so the citation
    # has to carry the repository: a bare sha resolves to nothing here and a reader cannot check
    # where the slice's boundary came from. Both parts come from the results file, which records
    # what the run fetched, rather than from a literal in this generator.
    upstream = data.get("upstream") or {}
    repo = upstream.get("repo") or "unknown"
    ref = upstream.get("ref") or ""
    where = "%s@%s" % (repo, ref[:7]) if ref else repo
    lines = [
        "| slice | phishing scored | flagged at %s | recall | benign scored | flagged | benign FPR |" % line,
        "| --- | --- | --- | --- | --- | --- | --- |",
        "| packed slice, the first 6,000 packed messages | " + row(packed).strip("| ") + " |",
        "| excluded slice, past the cap at %s | " % where + row(excluded).strip("| ") + " |",
    ]
    return "\n".join(lines)


def main(argv=None) -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--write", action="store_true", help="rewrite the table in docs/EXTERNAL.md")
    parser.add_argument("--check", action="store_true",
                        help="the default; named so check_all discovers this as a guard")
    args = parser.parse_args(argv)

    wanted = build_table()
    with open(PAGE, encoding="utf-8") as fh:
        page = fh.read()
    found = TABLE.search(page)
    if not found:
        print("render_slice_table: docs/EXTERNAL.md has no slice table to rewrite; the page was "
              "restructured and this generator would be writing nowhere", file=sys.stderr)
        return 1
    if found.group(0) == wanted:
        print("slice table: %d row(s) match eval/results/slice_transfer.json at the shipped line"
          % (len(wanted.splitlines()) - 2))
        return 0
    if not args.write:
        print("slice table: docs/EXTERNAL.md does not carry the recomputed table - run --write",
              file=sys.stderr)
        for old, new in zip(found.group(0).splitlines(), wanted.splitlines()):
            if old != new:
                print("  page:   %s\n  wanted: %s" % (old, new), file=sys.stderr)
        return 1
    with open(PAGE, "w", encoding="utf-8") as fh:
        fh.write(page[:found.start()] + wanted + page[found.end():])
    print("wrote the slice table in docs/EXTERNAL.md")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
