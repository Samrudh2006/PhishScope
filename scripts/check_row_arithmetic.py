#!/usr/bin/env python3
"""Fail when a markdown row's F1 is not what its own precision and recall give.

A row that states precision, recall and F1 is one measurement, so the three numbers have to be
consistent with each other. When they are not, the row is a mixture: numbers copied from two
runs, or a column read one place over. Both read to a stranger as a single measurement, and
neither is caught by a check that only asks whether each number appears somewhere in the tree.

The case this exists for came from another repository: a README row stating precision 0.9404,
recall 0.9562 and F1 0.9334. Each number was real and each came from a different run - and F1
from those two is 0.9482, so the row could not describe any single measurement at all. Nothing
in either repository looked at the row as a whole.

Checked: every markdown table with precision, recall and F1 columns, in the README and in
docs/*.md. A cell that is not a plain number (a dash, "n/a", a range) is skipped and counted,
so the run says how much of the row set it actually examined.

    python3 scripts/check_row_arithmetic.py
"""

from __future__ import annotations

import glob
import os
import re
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
CELL = re.compile(r"^\**\s*(\d+(?:\.\d+)?)\s*\**$")
SEPARATOR = re.compile(r"^\|?\s*:?-{2,}")
HEADERS = {"precision": "precision", "recall": "recall", "f1": "f1"}


def tables(path: str):
    """Yield (header cells, data rows, first line number) for each markdown table in a file."""
    with open(path, encoding="utf-8", errors="replace") as handle:
        lines = handle.read().splitlines()
    index = 0
    while index < len(lines):
        line = lines[index]
        if not line.lstrip().startswith("|"):
            index += 1
            continue
        header = [c.strip().strip("*").lower() for c in line.strip().strip("|").split("|")]
        if index + 1 >= len(lines) or not SEPARATOR.match(lines[index + 1].strip()):
            index += 1
            continue
        start = index + 2
        rows = []
        cursor = start
        while cursor < len(lines) and lines[cursor].lstrip().startswith("|"):
            rows.append((cursor + 1, [c.strip() for c in lines[cursor].strip().strip("|").split("|")]))
            cursor += 1
        yield header, rows
        index = cursor


def check(path: str, rel: str) -> tuple:
    problems, checked, skipped = [], 0, 0
    for header, rows in tables(path):
        columns = {}
        for position, name in enumerate(header):
            if name in HEADERS and HEADERS[name] not in columns:
                columns[HEADERS[name]] = position
        if len(columns) < 3:
            continue
        for number, cells in rows:
            values = {}
            for key, position in columns.items():
                match = CELL.match(cells[position]) if position < len(cells) else None
                if match:
                    values[key] = float(match.group(1))
            if len(values) < 3:
                skipped += 1
                continue
            checked += 1
            precision, recall, f1 = values["precision"], values["recall"], values["f1"]
            if precision + recall == 0:
                continue
            expected = 2 * precision * recall / (precision + recall)
            # The tolerance is one unit in the last printed place of F1: the row rounded.
            places = len(str(f1).split(".")[1]) if "." in str(f1) else 0
            tolerance = 10 ** -places if places else 0.5
            if abs(f1 - expected) > tolerance:
                problems.append(
                    "%s:%d: F1 %.4f does not follow from precision %.4f and recall %.4f "
                    "(they give %.4f); the row mixes measurements"
                    % (rel, number, f1, precision, recall, expected))
    return problems, checked, skipped


def main() -> int:
    paths = [os.path.join(ROOT, "README.md")] + sorted(glob.glob(os.path.join(ROOT, "docs", "*.md")))
    problems, checked, skipped = [], 0, 0
    for path in paths:
        found, one, many = check(path, os.path.relpath(path, ROOT))
        problems += found
        checked += one
        skipped += many
    if problems:
        for item in problems:
            print("  " + item)
        print("%d row(s) checked, %d skipped for a cell that is not a number, %d inconsistent"
              % (checked, skipped, len(problems)))
        return 1
    print("every row's F1 follows from its own precision and recall: %d row(s) checked, "
          "%d skipped for a cell that is not a number" % (checked, skipped))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
