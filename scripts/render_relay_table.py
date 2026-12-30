#!/usr/bin/env python3
"""Write docs/EXTERNAL.md's relay table from eval/results/relay_rewrite.json.

The table states what the shipped engine does to ham, spam and phishing on the held-out
split, and what would change if a list-relay exemption shipped. Both rows are measured by
scripts/measure_relay_rewrite.py and committed; the table was typed, so a re-measurement
left it quoting the previous numbers, and the header's cutoff was typed as well.

    python3 scripts/render_relay_table.py --write    # rewrite the table
    python3 scripts/render_relay_table.py            # check (the default, run by check_all)

The row format is imported from check_relay_numbers rather than copied, so the generator
and the guard cannot disagree about how a count or a rate is written. The prose around the
table stays hand-written; check_relay_numbers still requires the figures those sentences
quote.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "scripts"))

from check_relay_numbers import row  # noqa: E402
try:
    from phishscope.atomic_io import write_text
except ImportError:  # run from scripts/ with the package not yet on the path
    import os as _os, sys as _sys
    _sys.path.insert(0, _os.path.dirname(_os.path.dirname(_os.path.abspath(__file__))))
    from phishscope.atomic_io import write_text

PAGE = os.path.join(ROOT, "docs", "EXTERNAL.md")
RESULTS = os.path.join(ROOT, "eval", "results", "relay_rewrite.json")

TABLE = re.compile(r"\| Held-out split, shipped cutoff [\d.]+ \|.*?\| with the relay exemption \|[^\n]*", re.S)


def _field(node: dict, key: str, where: str):
    if key not in node:
        raise SystemExit("render_relay_table: %s has no %r - nothing was written" % (where, key))
    return node[key]


def build_table() -> str:
    with open(RESULTS, encoding="utf-8") as fh:
        data = json.load(fh)
    line = _field(data, "line", "relay_rewrite.json")
    labels = _field(data, "by_label", "relay_rewrite.json")
    before = {name: _field(block, "before", name) for name, block in labels.items()}
    after = {name: _field(block, "after", name) for name, block in labels.items()}
    return "\n".join([
        "| Held-out split, shipped cutoff %s | ham flagged | ham rate | spam flagged | "
        "phishing flagged | recall |" % line,
        "| --- | ---: | ---: | ---: | ---: | ---: |",
        row("as shipped", before),
        row("with the relay exemption", after),
    ])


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
        print("render_relay_table: docs/EXTERNAL.md has no relay table to rewrite; the page was "
              "restructured and this generator would be writing nowhere", file=sys.stderr)
        return 1
    if found.group(0) == wanted:
        print("relay table: %d row(s) and the cutoff match eval/results/relay_rewrite.json"
          % (len(wanted.splitlines()) - 2))
        return 0
    if not args.write:
        print("relay table: docs/EXTERNAL.md does not carry the recomputed table - run --write",
              file=sys.stderr)
        for old, new in zip(found.group(0).splitlines(), wanted.splitlines()):
            if old != new:
                print("  page:   %s\n  wanted: %s" % (old, new), file=sys.stderr)
        return 1
    write_text(PAGE, page[:found.start()] + wanted + page[found.end():])
    print("wrote the relay table in docs/EXTERNAL.md")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
