"""A count on a line about a slice is checked against that slice's own row.

The defect this covers: the comparison row said "2.6% (5 of 191 held-out)" while the committed
modern_ham slice had been 2 of 191 since the refit. The check that should have caught it only
looked at counts whose total was the pooled ham total, 1,475, so the line was skipped as "a
different population". The mutation here is derived from the data, not written by hand: take
the real line, replace the count with one that is not in the committed row, and the check must
reject it.
"""

from __future__ import annotations

import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "scripts"))

import check_ham_fp_count as guard  # noqa: E402


def _line_and_row():
    lines = open(os.path.join(ROOT, "README.md"), encoding="utf-8").read().splitlines()
    for line in lines:
        if line.lstrip().startswith("|") and guard.SHIPPED_LABEL.search(line):
            for match in guard.COUNT.finditer(line):
                total = int(match.group(2).replace(",", ""))
                if total in guard.populations():
                    return line, total, int(match.group(1))
    raise AssertionError("no shipped table row states a count against a slice population")


def test_the_committed_row_passes():
    line, total, count = _line_and_row()
    problems, _checked, slices = guard.scan([line], "README.md", 1475, 14, 0.0095,
                                            guard.populations())
    assert problems == [], problems
    assert slices == 1, "the row was skipped instead of checked against its slice"


def test_a_count_the_slice_does_not_carry_fails():
    line, total, count = _line_and_row()
    fp = guard.populations()[total][0][1]
    # Replace the matched count itself, not the first occurrence of the same digits: the line
    # also carries figures like 0.942, and a string replace hits those first.
    match = next(m for m in guard.COUNT.finditer(line)
                 if int(m.group(2).replace(",", "")) == total)
    wrong = line[:match.start(1)] + str(fp + 1) + line[match.end(1):]
    assert wrong != line, "the mutation did not change the line"
    problems, _checked, _slices = guard.scan([wrong], "README.md", 1475, 14, 0.0095,
                                             guard.populations())
    assert problems and "modern_ham" in problems[0], problems


def test_a_variant_row_is_not_treated_as_todays_number():
    """A table row about a model that was not shipped is a measurement of something else."""
    line = "| with the relay exemption | 13 of 1,475 | 0.88% |"
    problems, checked, _slices = guard.scan([line], "docs/EXTERNAL.md", 1475, 14, 0.0095,
                                            guard.populations())
    assert problems == [] and checked == 0, (problems, checked)
