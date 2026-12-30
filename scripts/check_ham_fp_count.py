"""Fails when an "N of M" ham count disagrees with the rate and the population it sits beside.

The README's header said "1.90% of ham flagged (140 of 1,475)" for months. The rate
was right and the count was not: 140 was every false positive, ham and spam
together, and the ham-only count at the shipped cutoff is 28. A reader checking
the arithmetic would have found 140/1,475 = 9.5%, which is not the number the line
claims, so the count and the rate have to be checked against each other rather
than each against the results file alone.

The first version of this check compared only counts whose total was the pooled ham total,
1,475. That left the other populations unwatched, and a comparison row sat in the README
saying "2.6% (5 of 191 held-out)" while the committed modern_ham slice had been 2 of 191 since
the refit: the total did not match the pooled one, so the line was skipped as "a different
population" and nothing else looked at it. Every population in per_source_test.csv is now
checked the same way, so a count on a line about a slice is covered by the same rule as one
about the pooled split.

    python3 scripts/check_ham_fp_count.py
"""

from __future__ import annotations

import csv
import glob
import json
import os
import re
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

# "28 of 1,475 ham", "(140 of 1,475)", "(5 of 191 held-out)". The total is what identifies the
# population, so the count is read wherever it sits rather than only inside a bare parenthesis.
# Two digits is enough for a total: hard_ham has 70 rows, so "9 of 70" is a claim about a
# measured population and a floor of three digits let it through unchecked. A total that is not
# the pooled ham and not one of the slice sizes is skipped below, so a small total can only
# match something this repository actually measures.
COUNT = re.compile(r"(\d[\d,]*)\s+of\s+([\d,]{2,})")
# A change row records a move ("13 -> 11 of 191") and is true forever, so it is not a claim
# about today and is not checked against today's numbers.
HISTORY = ("->", "\u2192")
# A table row about a variant ("with the relay exemption") is a measurement of something that
# was not shipped, so its counts are not today's counts. The rows that describe the product are
# the ones labelled as shipped or by name; prose is a claim about today unless it shows a move.
SHIPPED_LABEL = re.compile(r"as shipped|phishscope", re.I)
RATE = re.compile(r"(\d+\.\d+)%")


def populations() -> dict:
    """Every all-negative slice in the per-source table, keyed by its size.

    A slice is a population a page can count against: `modern_ham` has 191 rows and none of
    them malicious, so "N of 191" on a page is a claim about its false positives. Slices with
    positives are recall claims and are checked by the guards that own recall.
    """
    path = os.path.join(ROOT, "eval", "results", "per_source_test.csv")
    found: dict = {}
    with open(path, encoding="utf-8") as handle:
        for row in csv.DictReader(handle):
            size = int(row["n"])
            if size == 0 or int(row["negatives"]) != size:
                continue
            found.setdefault(size, []).append(
                (row["source"], int(row["fp"]), float(row["fp_rate"])))
    return found


def scan(lines, rel, ham, expected, rate, slices) -> tuple:
    """The check itself, on lines of text, so a test can feed it a mutated line.

    Returns (problems, pooled_claims, slice_claims).
    """
    checked = 0
    checked_slices = 0
    problems = []
    for number, line in enumerate(lines, 1):
        if any(mark in line for mark in HISTORY):
            continue
        if line.lstrip().startswith("|") and not SHIPPED_LABEL.search(line):
            continue
        for match in COUNT.finditer(line):
            count_text = match.group(1)
            total_text = match.group(2)
            # Only the rate written beside this count, not every rate on the line: a sentence
            # listing four slices has four rates and one count in each clause.
            before = line[:match.start()]
            nearest = list(RATE.finditer(before))
            rates = [nearest[-1].group(1)] if nearest else []
            # "95% CI 4.0% to 17.5%, 6 of 70": the rate nearest the count is the top of an
            # interval, not the rate beside it. A bound introduced by "to" or a dash is a bound,
            # and comparing it with the committed rate would fail a line that is exactly right.
            if rates and re.search(r"(?:\bto|[\u2013\u2014-])\s*$", before[:nearest[-1].start()]):
                rates = []
            total = int(total_text.replace(",", ""))
            count = int(count_text.replace(",", ""))
            if total != ham and total in slices:
                # A slice population: the same claim, against its own row. Several slices can
                # share a size, so the count has to match one of them.
                checked_slices += 1
                for name, fp, slice_rate in slices[total]:
                    if count == fp:
                        if rates and abs(float(rates[0]) / 100 - slice_rate) > 0.0006:
                            problems.append(
                                f"{rel}:{number}: says {rates[0]}% beside {count} of "
                                f"{total} {name}, the committed rate is {slice_rate:.2%}")
                        break
                else:
                    problems.append(
                        f"{rel}:{number}: says {count} of {total}, the committed "
                        f"{'/'.join(n for n, _f, _r in slices[total])} row has "
                        f"{'/'.join(str(f) for _n, f, _r in slices[total])}")
                continue
            if total != ham:
                continue  # a population nothing in this repository measures
            checked += 1
            if count != expected:
                problems.append(
                    f"{rel}:{number}: says {count} of {total} ham, "
                    f"the rate {rate:.2%} on {ham} ham is {expected}")
            for value in rates:
                if abs(float(value) / 100 - rate) > 0.0006:
                    problems.append(
                        f"{rel}:{number}: says {value}% beside the {total}-ham count, "
                        f"the committed rate is {rate:.2%}")
    return problems, checked, checked_slices


def main() -> int:
    with open(os.path.join(ROOT, "eval", "results", "metrics.json"), encoding="utf-8") as fh:
        pooled = json.load(fh)["test_pooled"]
    ham = int(pooled["ham"])
    rate = float(pooled["ham_false_positive_rate"])
    expected = round(rate * ham)

    paths = ([os.path.join(ROOT, "README.md")]
             + sorted(glob.glob(os.path.join(ROOT, "docs", "*.md")))
             + [os.path.join(ROOT, "docs", "index.html")])
    slices = populations()
    problems = []
    checked = checked_slices = 0
    for path in paths:
        rel = os.path.relpath(path, ROOT)
        with open(path, encoding="utf-8", errors="replace") as fh:
            found, one, many = scan(fh.read().splitlines(), rel, ham, expected, rate, slices)
        problems += found
        checked += one
        checked_slices += many

    print(f"ham false-positive counts checked: {checked} against the pooled split "
          f"(expected {expected} of {ham} at {rate:.2%}), {checked_slices} against a slice")
    if problems:
        for item in problems:
            print("  " + item)
        return 1
    print("every ham count and rate on a page agrees with the results files: %d count(s) "
          "against %d pooled ham, %d against a slice" % (checked, ham, checked_slices))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
