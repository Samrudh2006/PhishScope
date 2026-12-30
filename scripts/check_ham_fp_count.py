"""Fails when a "N of M ham" count disagrees with the rate and the ham total it sits beside.

The README's header said "1.90% of ham flagged (140 of 1,475)" for months. The rate
was right and the count was not: 140 was every false positive, ham and spam
together, and the ham-only count at the shipped cutoff is 28. A reader checking
the arithmetic would have found 140/1,475 = 9.5%, which is not the number the line
claims, so the count and the rate have to be checked against each other rather
than each against the results file alone.

    python3 scripts/check_ham_fp_count.py
"""

from __future__ import annotations

import glob
import json
import os
import re
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

# "28 of 1,475 ham" / "(140 of 1,475)" on a line about the ham false-positive rate.
COUNT = re.compile(r"(\d[\d,]*)\s+of\s+([\d,]+)\s+ham|\((\d[\d,]*)\s+of\s+([\d,]+)\)")
RATE = re.compile(r"(\d+\.\d+)%")


def main() -> int:
    with open(os.path.join(ROOT, "eval", "results", "metrics.json"), encoding="utf-8") as fh:
        pooled = json.load(fh)["test_pooled"]
    ham = int(pooled["ham"])
    rate = float(pooled["ham_false_positive_rate"])
    expected = round(rate * ham)

    paths = [os.path.join(ROOT, "README.md")] + sorted(glob.glob(os.path.join(ROOT, "docs", "*.md")))
    checked = 0
    problems = []
    for path in paths:
        rel = os.path.relpath(path, ROOT)
        with open(path, encoding="utf-8", errors="replace") as fh:
            for number, line in enumerate(fh, 1):
                if "ham" not in line.lower():
                    continue
                rates = RATE.findall(line)
                for match in COUNT.finditer(line):
                    count_text = match.group(1) or match.group(3)
                    total_text = match.group(2) or match.group(4)
                    total = int(total_text.replace(",", ""))
                    if total != ham:
                        continue  # a different population, not this claim
                    checked += 1
                    count = int(count_text.replace(",", ""))
                    if count != expected:
                        problems.append(
                            f"{rel}:{number}: says {count} of {total} ham, "
                            f"the rate {rate:.2%} on {ham} ham is {expected}")
                    for value in rates:
                        if abs(float(value) / 100 - rate) > 0.0006:
                            problems.append(
                                f"{rel}:{number}: says {value}% beside the {total}-ham count, "
                                f"the committed rate is {rate:.2%}")

    print(f"ham false-positive counts checked: {checked} "
          f"(expected {expected} of {ham} at {rate:.2%})")
    if problems:
        for item in problems:
            print("  " + item)
        return 1
    print("every ham count and rate on a page agrees with eval/results/metrics.json: "
          "%d count(s) checked against %d ham" % (checked, ham))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
