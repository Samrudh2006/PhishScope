"""A row that states precision, recall and F1 has to be one measurement.

The row this covers was found in another repository: precision 0.9404, recall 0.9562, F1
0.9334. Each number was real, each came from a different run, and F1 from the first two is
0.9482 - so the row could not describe any single measurement. Every number in the tree was
correct; only the row was wrong, which is why nothing caught it.
"""

from __future__ import annotations

import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "scripts"))

import check_row_arithmetic as guard  # noqa: E402

TABLE = """| configuration | precision | recall | F1 |
| --- | ---: | ---: | ---: |
| %s |
"""


def _check(tmp_path, cells):
    path = tmp_path / "page.md"
    path.write_text(TABLE % cells, encoding="utf-8")
    return guard.check(str(path), "page.md")


def test_the_committed_rows_are_consistent():
    problems, checked, _skipped = guard.check(os.path.join(ROOT, "README.md"), "README.md")
    assert problems == [], problems
    assert checked > 0, "no row was checked: the guard would pass on anything"


def test_a_row_mixed_from_two_runs_fails(tmp_path):
    problems, checked, _skipped = _check(tmp_path, "shipped | 0.9404 | 0.9562 | 0.9334")
    assert checked == 1
    assert problems and "mixes measurements" in problems[0], problems


def test_a_row_rounded_to_three_places_is_not_flagged(tmp_path):
    """0.967 and 0.987 give 0.9769, printed 0.977: the row rounded, and that is not a defect."""
    problems, _checked, _skipped = _check(tmp_path, "enriched | 0.967 | 0.987 | 0.977")
    assert problems == [], problems
