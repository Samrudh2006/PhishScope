"""The interval beside a per-source rate is part of the measurement.

Wilson, not the textbook normal approximation: the normal interval has zero width at
0 of n and at n of n, and the small slices here land on those boundaries - the ham-only
slices are 0 of their phishing, and hard_ham flags 9 of 70. A zero-width interval at a
boundary would say "measured exactly" about the least measured thing on the page.
"""

from __future__ import annotations

import csv
import os

from phishscope.evaluate import wilson

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def test_reference_values():
    """Checked against published Wilson values for 5 of 10, 0 of 10 and 10 of 10."""
    low, high = wilson(5, 10)
    assert abs(low - 0.2366) < 1e-4
    assert abs(high - 0.7634) < 1e-4

    low, high = wilson(0, 10)
    assert low == 0.0
    assert abs(high - 0.2775) < 1e-4

    low, high = wilson(10, 10)
    assert abs(low - 0.7225) < 1e-4
    assert high == 1.0


def test_a_slice_with_no_messages_has_no_interval():
    assert wilson(0, 0) is None


def test_the_interval_narrows_as_the_slice_grows():
    widths = []
    for total in (10, 100, 1000, 10000):
        low, high = wilson(round(0.9 * total), total)
        widths.append(high - low)
    assert widths == sorted(widths, reverse=True), widths


def test_the_interval_contains_the_point_estimate_and_stays_inside_zero_to_one():
    for successes, total in ((0, 5), (1, 5), (4, 8), (76, 91), (1643, 1721), (1721, 1721)):
        low, high = wilson(successes, total)
        assert 0.0 <= low <= successes / total <= high <= 1.0


def test_the_committed_rows_carry_their_interval():
    """Read the committed CSV, not a fresh computation: a refactor that drops the
    columns is a measurement loss, and it would otherwise pass every check."""
    path = os.path.join(ROOT, "eval", "results", "per_source_test.csv")
    with open(path, encoding="utf-8", newline="") as handle:
        rows = list(csv.DictReader(handle))
    assert rows, "per_source_test.csv has no rows"
    for row in rows:
        if int(row["positives"]):
            low, high = float(row["recall_ci_low"]), float(row["recall_ci_high"])
            assert low <= float(row["recall"]) <= high, row["source"]
        else:
            assert not row["recall_ci_low"], f"{row['source']} has no phishing and should have no recall interval"
        if int(row["negatives"]):
            low, high = float(row["fp_rate_ci_low"]), float(row["fp_rate_ci_high"])
            assert low <= float(row["fp_rate"]) <= high, row["source"]
        else:
            assert not row["fp_rate_ci_low"], f"{row['source']} has no ham and should have no FP interval"


def test_the_smallest_slice_is_the_one_the_page_calls_weak():
    """nazario_2005 is 8 messages, and its interval is wide enough that its recall
    cannot be ordered against its neighbours. If that stops being true, the sentence
    on the page and in the README has to change with it."""
    path = os.path.join(ROOT, "eval", "results", "per_source_test.csv")
    with open(path, encoding="utf-8", newline="") as handle:
        rows = {row["source"]: row for row in csv.DictReader(handle)}
    smallest = min((row for row in rows.values() if int(row["positives"])),
                   key=lambda row: int(row["n"]))
    assert smallest["source"] == "nazario_2005", smallest["source"]
    assert int(smallest["n"]) == 8
    width = float(smallest["recall_ci_high"]) - float(smallest["recall_ci_low"])
    assert width > 0.5, width
