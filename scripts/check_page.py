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

UNGUARDED: list[str] = []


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

    # The per-source and ham-slice rows come from per_source_test.csv. Each figure is
    # compared where the page states it - beside its own label - because a value that
    # appears anywhere on the page can be satisfied by a different row's number.
    import csv
    per_source = {r["source"]: r for r in
                  csv.DictReader(open(os.path.join(ROOT, "eval", "results", "per_source_test.csv"),
                                      encoding="utf-8"))}
    row_cells = {}
    for line in page.splitlines():
        if 'data-label="split"' not in line:
            continue
        for segment in line.split("<tr>")[1:]:
            parsed = [re.sub(r"<[^>]+>", "", c).strip()
                      for c in re.findall(r"<td[^>]*>(.*?)</td>", segment)]
            if len(parsed) >= 3:
                row_cells[parsed[0]] = parsed[2]

    def beside(cell: str, label: str) -> str | None:
        m = re.search(re.escape(label) + r"(?![\w])\s+([0-9.]+)(%?)", cell)
        return (m.group(1) + m.group(2)) if m else None

    source_labels = [("phishing_pot", "phishing_pot"), ("Nazario #0", "nazario_0"),
                     ("#1", "nazario_1"), ("#2", "nazario_2"), ("#3", "nazario_3"),
                     ("2005", "nazario_2005")]
    cell = row_cells.get("per-source recall", "")
    for label, key in source_labels:
        checks += 1
        want = f"{float(per_source[key]['recall']):.3f}"
        got = beside(cell, label)
        if got != want:
            failures.append(f"per-source row says {label} {got!r}, the run says {want!r}")

    ham_labels = [("easy_ham_2", "spamassassin_easy_ham_2"), ("easy_ham", "spamassassin_easy_ham"),
                  ("modern_ham", "modern_ham"), ("hard_ham", "spamassassin_hard_ham")]
    cell = row_cells.get("ham slices", "")
    for label, key in ham_labels:
        row = per_source[key]
        value = 100 * float(row["fp_rate"])
        checks += 1
        got = beside(cell, label)
        allowed = {f"{value:.1f}%", f"{value:.2f}%", f"{f'{value:.2f}'.rstrip('0').rstrip('.')}%"}
        if got is None or f"{got}" not in allowed:
            failures.append(f"ham row says {label} {got!r}, the run says one of {sorted(allowed)}")
        if label in ("modern_ham", "hard_ham"):
            checks += 1
            if f"({row['fp']} of {row['n']})" not in cell:
                failures.append(f"ham row does not carry {row['fp']} of {row['n']} for {label}")

    # The test count is collected by the build, not typed: scripts/test_count.py writes
    # eval/results/test_count.json and the page must state that number.
    counts_file = os.path.join(ROOT, "eval", "results", "test_count.json")
    if not os.path.exists(counts_file):
        failures.append("eval/results/test_count.json is missing: run scripts/test_count.py")
    else:
        collected = json.load(open(counts_file, encoding="utf-8"))["count"]
        checks += 1
        if f"{collected} tests" not in page:
            failures.append(f"page does not state the {collected} tests the build collected")

    # The operating point on the cross-corpus row is calibration.json's
    # recall_at_fpr_1pct, not a figure from cross_corpus.json.
    cal = json.load(open(os.path.join(ROOT, "eval", "results", "calibration.json"),
                         encoding="utf-8"))
    # Both directions are stated, each beside its own label: a transfer that works one
    # way and not the other is the finding, so a reader must not see half of it.
    for key, label in (("pot_to_nazario", "phishing_pot &rarr; Nazario"),
                       ("nazario_to_pot", "Nazario &rarr; phishing_pot")):
        checks += 1
        value = f"{100 * cal[key]['recall_at_fpr_1pct']:.1f}%"
        segment = page.split(label, 1)[1][:160] if label in page else ""
        if value not in segment:
            failures.append(f"{label} does not state its own recall at 1% FP as {value}")

    cross = json.load(open(os.path.join(ROOT, "eval", "results", "cross_corpus.json"),
                           encoding="utf-8"))
    for key in ("pot_to_nazario", "nazario_to_pot"):
        checks += 1
        value = f"{cross[key]['test_auc']:.3f}"
        if value not in page:
            failures.append(f"page does not carry the {key} AUC {value}")

    if others:
        print("also read from per_source_test.csv, cross_corpus.json and calibration.json: "
              + ", ".join(sorted(set(others))))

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
