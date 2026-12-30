#!/usr/bin/env python3
"""Write docs/EXTERNAL.md's message-level table from the results files.

That table is the page's central claim about the tool's behaviour on mail it was not
trained on: how much of a 2008 ham corpus, a spam corpus and a 419 corpus reach a
malicious verdict at the engine's own line. Every number in it is recomputed by
scripts/external_messages.py and scripts/measure_escalated_evidence.py, and until now
the table was typed - so a refit moved the numbers and left the table stating the
previous model's behaviour. It happened once already: the page kept a 46.5-line table
after the model moved to 49.5.

    python3 scripts/render_external_table.py --write    # rewrite the table
    python3 scripts/render_external_table.py            # check (the default, run by check_all)

The generator owns the numbers; the prose around the table stays hand-written, because
that is where the judgement lives. check_external_numbers still guards the sentences.

The formatting helpers are imported from check_external_numbers rather than copied: a
generator and a guard with their own idea of "two decimals below 10%, one above" would
disagree on exactly the values near the boundary, and then one of them is wrong and
nobody knows which.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "scripts"))

from check_external_numbers import cell, pct  # noqa: E402
try:
    from phishscope.atomic_io import write_text
except ImportError:  # run from scripts/ with the package not yet on the path
    import os as _os, sys as _sys
    _sys.path.insert(0, _os.path.dirname(_os.path.dirname(_os.path.abspath(__file__))))
    from phishscope.atomic_io import write_text

PAGE = os.path.join(ROOT, "docs", "EXTERNAL.md")
MESSAGES = os.path.join(ROOT, "eval", "results", "external_messages.json")
ESCALATED = os.path.join(ROOT, "eval", "results", "escalated_evidence.json")

COLUMNS = (("ceas_ham", "CEAS ham"), ("ceas_spam", "CEAS spam"), ("nigerian_fraud", "Nigerian fraud"))

# The block the generator owns: from the header row to the last row, replaced whole.
TABLE = re.compile(r"\| Metric \| CEAS ham \([^)]*\).*?\| Highest score seen \|[^\n]*", re.S)


def _field(node: dict, key: str, where: str):
    if key not in node:
        raise SystemExit("render_external_table: %s has no %r - nothing was written" % (where, key))
    return node[key]


def build_table() -> str:
    with open(MESSAGES, encoding="utf-8") as fh:
        messages = json.load(fh)
    with open(ESCALATED, encoding="utf-8") as fh:
        escalated = json.load(fh)

    sets = _field(messages, "sets", "external_messages.json")
    ev = _field(escalated, "sets", "escalated_evidence.json")
    cutoffs = _field(messages, "cutoffs", "external_messages.json")
    malicious, suspicious = cutoffs["malicious"], cutoffs["suspicious"]

    header = "| Metric | " + " | ".join(
        "%s (%s)" % (label, "{:,}".format(_field(_field(sets, key, "external_messages.json"),
                                                 "messages", "external_messages.json")))
        for key, label in COLUMNS) + " |"
    lines = [header, "| --- | ---: | ---: | ---: |"]

    def row(name: str, values: list[str]) -> str:
        return "| %s | %s |" % (name, " | ".join(values))

    def at_line(key: str, rate_field: str, count_field: str, bold: bool) -> str:
        data = _field(sets, key, "external_messages.json")
        text = cell(_field(data, count_field, key), _field(data, rate_field, key))
        return "**%s**" % text if bold else text

    lines.append(row("Malicious at the engine's own line (score >= %s)" % malicious,
                     [at_line(key, "rate_malicious", "scored_malicious", key == "nigerian_fraud")
                      for key, _label in COLUMNS]))
    lines.append(row("Suspicious or worse (score >= %s)" % suspicious,
                     [at_line(key, "rate_suspicious", "scored_suspicious_or_worse",
                              key == "nigerian_fraud") for key, _label in COLUMNS]))

    constant = []
    for key, _label in COLUMNS:
        block = _field(_field(ev, key, "escalated_evidence.json"), "at_no_model_constant",
                       "escalated_evidence.json")
        constant.append(cell(_field(block, "count", key), _field(block, "share", key)))
    lines.append(row("Malicious at the 70 constant (no model loaded)", constant))

    lines.append(row("Median score",
                     ["%d" % _field(_field(sets, key, "external_messages.json"), "median_score", key)
                      for key, _label in COLUMNS]))
    lines.append(row("Highest score seen",
                     ["%d" % _field(_field(sets, key, "external_messages.json"), "max_score", key)
                      for key, _label in COLUMNS]))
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
        print("render_external_table: docs/EXTERNAL.md has no message-level table to rewrite; "
              "the page was restructured and this generator would be writing nowhere",
              file=sys.stderr)
        return 1
    if found.group(0) == wanted:
        print("external table: %d rows match eval/results/external_messages.json and "
              "escalated_evidence.json" % (len(wanted.splitlines()) - 2))
        return 0
    if not args.write:
        print("external table: docs/EXTERNAL.md does not carry the recomputed table - run --write",
              file=sys.stderr)
        for old, new in zip(found.group(0).splitlines(), wanted.splitlines()):
            if old != new:
                print("  page:   %s\n  wanted: %s" % (old, new), file=sys.stderr)
        return 1
    write_text(PAGE, page[:found.start()] + wanted + page[found.end():])
    print("wrote the message-level table in docs/EXTERNAL.md")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
