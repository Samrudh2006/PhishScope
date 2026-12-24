#!/usr/bin/env python3
"""The page's figures must be the ones eval/results/metrics.json produces.

docs/index.html is hand-written and the metrics file is machine-written, so the two
drift the moment either moves. Each split row on the page is compared field by field
against the split of the same name, and the two rates the page quotes in prose are
checked against their own fields.

    python3 scripts/check_page.py

"270 tests" has no committed source - it is a count of the test suite at build time -
so it is printed as unguarded rather than silently accepted.
"""

from __future__ import annotations

import json
import os
import re
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PAGE = os.path.join(ROOT, "docs", "index.html")
METRICS = os.path.join(ROOT, "eval", "results", "metrics.json")

UNGUARDED = ["270 tests, count checked in CI",
             "48.4% recall at 1% false positives (not found in cross_corpus.json or calibration.json)"]


def cells(line: str) -> list[str]:
    return [re.sub(r"<[^>]+>", "", c).strip()
            for c in re.findall(r"<td[^>]*>(.*?)</td>", line)]


def main() -> int:
    page = open(PAGE, encoding="utf-8").read()
    metrics = json.load(open(METRICS, encoding="utf-8"))
    failures: list[str] = []
    checks = 0

    rows = 0
    others: list[str] = []
    for line in page.splitlines():
        if 'data-label="split"' not in line:
            continue
        # A single line can hold several rows, so each <tr> is taken on its own.
        for segment in line.split("<tr>")[1:]:
            row = cells(segment)
            if len(row) < 3:
                continue
            split = row[0]
            data = metrics.get(split)
            if not isinstance(data, dict):
                others.append(split)  # rows whose numbers come from other files
                continue
            rows += 1
            # Rows are phrased differently on purpose, so each figure is checked as
            # the number it is rather than as a sentence: the row must carry the split's
            # own counts and rates, in one of the two precisions the page uses.
            text = " ".join(row)
            wanted = [[f"{data['n']:,}"], [f"{data['phishing']:,}"], [f"{data['ham']:,}"],
                      [f"{data['precision']:.3f}", f"{data['precision']:.4f}"],
                      [f"{data['recall']:.3f}", f"{data['recall']:.4f}"]]
            if data["spam"]:
                wanted.append([f"{data['spam']:,}"])
            for options in wanted:
                checks += 1
                if not any(o in text for o in options):
                    failures.append(f"{split}: row does not carry {' or '.join(options)}")

    checks += 1
    if rows == 0:
        failures.append("no split rows found on the page: the table moved and this check is blind")

    pooled = metrics["test_pooled"]
    for text, why in ((f"{100 * pooled['ham_false_positive_rate']:.2f}% of ham flagged",
                       "ham false-positive rate"),
                      (f"{100 * pooled['spam_detection_rate']:.1f}% of the spam",
                       "spam detection rate")):
        checks += 1
        if text not in page:
            failures.append(f"page is missing {text!r} ({why})")

    # The per-source and ham-slice rows come from per_source_test.csv, and the
    # cross-corpus row from cross_corpus.json. Each figure on those rows is checked
    # against the field it came from.
    import csv
    per_source = {r["source"]: r for r in
                  csv.DictReader(open(os.path.join(ROOT, "eval", "results", "per_source_test.csv"),
                                      encoding="utf-8"))}
    for source in ("phishing_pot", "nazario_0", "nazario_1", "nazario_2", "nazario_3",
                   "nazario_2005"):
        checks += 1
        value = f"{float(per_source[source]['recall']):.3f}"
        if value not in page:
            failures.append(f"page does not carry the recall {value} of {source}")
    for source, label in (("spamassassin_easy_ham", "easy_ham"),
                          ("spamassassin_easy_ham_2", "easy_ham_2"),
                          ("modern_ham", "modern_ham"),
                          ("spamassassin_hard_ham", "hard_ham")):
        row = per_source[source]
        value = 100 * float(row["fp_rate"])
        options = [f"{label} {value:.1f}%", f"{label} {value:.2f}%",
                   f"{label} {f'{value:.2f}'.rstrip('0').rstrip('.')}%"]
        checks += 1
        if not any(o in page for o in options):
            failures.append(f"page does not carry {label} at {value:.2f}%")
        if label in ("modern_ham", "hard_ham"):  # the two the page states counts for
            checks += 1
            if f"({row['fp']} of {row['n']})" not in page:
                failures.append(f"page does not carry {row['fp']} of {row['n']} for {label}")

    cross = json.load(open(os.path.join(ROOT, "eval", "results", "cross_corpus.json"),
                           encoding="utf-8"))
    for key in ("pot_to_nazario", "nazario_to_pot"):
        checks += 1
        value = f"{cross[key]['test_auc']:.3f}"
        if value not in page:
            failures.append(f"page does not carry the {key} AUC {value}")

    if others:
        UNGUARDED.append("rows pointing at other files: " + ", ".join(sorted(set(others))))

    for f in failures:
        print(f"FAIL {f}")
    if UNGUARDED:
        print("unguarded on this page (no committed source): " + "; ".join(UNGUARDED))
    if failures:
        print(f"{len(failures)} of {checks} checks failed")
        return 1
    print(f"page numbers match eval/results/metrics.json ({checks} checks)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
