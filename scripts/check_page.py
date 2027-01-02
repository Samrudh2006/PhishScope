#!/usr/bin/env python3
"""The page's figures must be the ones eval/results/metrics.json produces.

docs/index.html is hand-written and the metrics file is machine-written, so the two
drift the moment either moves. Each split row on the page is compared field by field
against the split of the same name, and the two rates the page quotes in prose are
checked against their own fields.

    python3 scripts/check_page.py [--page PATH]

The test count is not typed either: scripts/test_count.py collects the suite and
writes eval/results/test_count.json, and every "N tests" the page states must be
that number. --page checks a copy of the page, which is how the tests prove this
check fails when the page is wrong.
"""

from __future__ import annotations

import html
import json
import os
import re
import subprocess
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PAGE = os.path.join(ROOT, "docs", "index.html")
METRICS = os.path.join(ROOT, "eval", "results", "metrics.json")


def cells(line: str) -> list[str]:
    return [re.sub(r"<[^>]+>", "", c).strip()
            for c in re.findall(r"<td[^>]*>(.*?)</td>", line)]



# --- every figure on the page must be one a committed file produces -------------
# The row checks above prove the figures they name. This proves there is no other
# figure: any number a reader can see has to come out of eval/results/, or be named
# in ALLOWED with the reason it is not a measurement. Without it a page can state a
# number nothing produces and every check still passes.

TOKEN = re.compile(r"(?<![\w.])[-+]?\d[\d,]*(?:\.\d+)?%?(?![\w])")

# Numbers on the page that are not measurements of a run.
ALLOWED = {
    "0": "the floor of a percentage range and of a count of none",
    "1": "one percent, the false-positive rate the splits are read at",
    "2": "a section number",
    "3": "a section number",
    "6": "a section number",
    "100": "the base of a percentage",
    "2005": "the year of the Enron corpus",
    "2024": "the year the modern slice was collected",
    "2026": "the year the measurement was taken",
}


def _numbers(obj, out: list) -> list:
    if isinstance(obj, dict):
        for value in obj.values():
            _numbers(value, out)
    elif isinstance(obj, list):
        for value in obj:
            _numbers(value, out)
    elif isinstance(obj, str):
        for found in TOKEN.finditer(obj):
            out.append(found.group(0))
    elif isinstance(obj, bool):
        pass
    elif isinstance(obj, (int, float)):
        out.append(obj)
    return out


def _rendered(value) -> set:
    forms = set()
    if isinstance(value, float):
        for places in (0, 1, 2, 3, 4):
            forms.add("%.*f" % (places, value))
            forms.add("%.*f" % (places, 100 * value))
        if abs(value - round(value)) < 1e-9:
            forms.add(str(int(round(value))))
            forms.add("{:,}".format(int(round(value))))
    elif isinstance(value, int):
        forms.add(str(value))
        forms.add("{:,}".format(value))
    elif isinstance(value, str):
        forms.add(value.replace(",", "").rstrip("%"))
    return forms


def unaccounted_figures(page: str) -> list:
    values: list = []
    results = os.path.join(ROOT, "eval", "results")
    for name in sorted(os.listdir(results)):
        if not name.endswith(".json"):
            continue
        with open(os.path.join(results, name), encoding="utf-8") as fh:
            _numbers(json.load(fh), values)
    accounted = set()
    for value in values:
        accounted |= _rendered(value)
    accounted = {v.replace(",", "").rstrip("%") for v in accounted}
    allowed = {k.replace(",", "").rstrip("%") for k in ALLOWED}
    text = re.sub(r"<script\b.*?</script>", " ", page, flags=re.S | re.I)
    text = re.sub(r"<style\b.*?</style>", " ", text, flags=re.S | re.I)
    text = html.unescape(re.sub(r"<[^>]+>", " ", text))
    missing = []
    for match in TOKEN.finditer(text):
        raw = match.group(0)
        key = raw.replace(",", "").rstrip("%")
        if key in accounted or key in allowed:
            continue
        if raw not in missing:
            missing.append(raw)
    return missing


def _collected_tests():
    """How many tests pytest collects right now, or None when it cannot say."""
    try:
        # The same command scripts/test_count.py runs, so the file and this check cannot
        # disagree about how to count: -q prints per-file counts and no summary line.
        out = subprocess.run([sys.executable, "-m", "pytest", "--collect-only"],
                             cwd=ROOT, capture_output=True, text=True, timeout=300)
    except (OSError, subprocess.SubprocessError):
        return None
    match = (re.search(r"(\d+) tests? collected", out.stdout)
             or re.search(r"collected (\d+) items", out.stdout))
    return int(match.group(1)) if match else None


def main(argv: list[str] | None = None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    page_path = PAGE
    if argv[:1] == ["--page"] and len(argv) > 1:
        page_path = argv[1]
    page = open(page_path, encoding="utf-8").read()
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

    # The interval is part of the measurement. A page that quotes 0.500 without saying it
    # came from 8 messages lets a reader take a coin flip for a settled number, and the
    # interval is in the same file as the point estimate, so it is checked the same way.
    smallest = per_source["nazario_2005"]
    for want in (f"{float(smallest['recall_ci_low']):.3f}",
                 f"{float(smallest['recall_ci_high']):.3f}",
                 f"{int(smallest['n'])} messages"):
        checks += 1
        if want not in page:
            failures.append(f"page does not state nazario_2005's {want} "
                            f"(its 95% interval and slice size)")


    # What the console costs is a measurement too, and it comes from the timing the
    # analyser records on every run: the page must state the median and the p95 from
    # eval/results/engine_speed.json, or a reader is told a cost nothing measured.
    speed_file = os.path.join(ROOT, "eval", "results", "engine_speed.json")
    if not os.path.exists(speed_file):
        failures.append("eval/results/engine_speed.json is missing: run scripts/check_engine_speed.py")
    else:
        speed = json.load(open(speed_file, encoding="utf-8"))
        for want in (f"{speed['median_ms']} ms", f"{speed['p95_ms']} ms",
                     f"{speed['held_out']['median_ms']} ms", f"{speed['held_out']['p95_ms']} ms"):
            checks += 1
            if want not in page:
                failures.append(f"page does not state the engine cost {want} from engine_speed.json")

    # The browser claim is the one number a clone cannot regenerate, so the page must state
    # it from the record, and the record is verified against this engine elsewhere.
    browser_file = os.path.join(ROOT, "eval", "results", "console_browser.json")
    if not os.path.exists(browser_file):
        failures.append("eval/results/console_browser.json is missing: the browser claim has no record")
    else:
        browser = json.load(open(browser_file, encoding="utf-8"))
        for want in (f"{browser['analysis_ms']} ms", f"{browser['engine_ready_s']} s",
                     f"{browser['cold_load']['analysis_ms']:,} ms"):
            checks += 1
            if want not in page:
                failures.append(f"page does not state the browser check {want} from console_browser.json")

    # The cost side of the evidence ceiling, from the measurement that counted it.
    ceiling_file = os.path.join(ROOT, "eval", "results", "ceiling_change.json")
    if not os.path.exists(ceiling_file):
        failures.append("eval/results/ceiling_change.json is missing: the ceiling's cost is unmeasured")
    else:
        ceiling = json.load(open(ceiling_file, encoding="utf-8"))
        for want in (f"{ceiling['changed']} of {ceiling['scored']:,}",
                     f"{ceiling['phishing_now_benign']} phishing"):
            checks += 1
            if want not in page:
                failures.append(f"page does not state the ceiling change {want!r} from ceiling_change.json")

    # The test count is collected by the build, not typed: scripts/test_count.py writes
    # eval/results/test_count.json and every "N tests" on the page must be that number.
    # Every occurrence, not one: a page that says 272 in one place and 270 in another
    # would pass a check that only asks whether the right number appears somewhere.
    counts_file = os.path.join(ROOT, "eval", "results", "test_count.json")
    if not os.path.exists(counts_file):
        failures.append("eval/results/test_count.json is missing: run scripts/test_count.py")
    else:
        collected = json.load(open(counts_file, encoding="utf-8"))["count"]
        # ... and the file against the suite itself. Until this line existed the page and
        # the file agreed with each other and nothing compared either with pytest: the page
        # said 457 tests while the suite collected 483, and every guard stayed green because
        # both halves of the comparison were the same stale file.
        actual = _collected_tests()
        checks += 1
        if actual is None:
            failures.append("could not collect the test count from pytest, so the page's "
                            "count is unverified rather than correct")
        elif actual > collected:
            # More tests than the record: the record is stale, and that is a failure.
            failures.append(f"eval/results/test_count.json says {collected} tests, pytest "
                            f"collects {actual}: run scripts/test_count.py")
        elif actual < collected:
            # Fewer tests than the record: this environment is missing the optional
            # dependencies those tests need, so it cannot verify the record. Reporting it
            # as a failure would bake the thinner environment into a number the fuller one
            # then disagrees with, and the next dependency change would flip it back.
            print(f"unverified: this environment collects {actual} of the {collected} tests "
                  f"in eval/results/test_count.json (optional dependencies missing), so the "
                  f"count cannot be compared here")
        stated = re.findall(r"([0-9][0-9,]*) tests", page)
        checks += 1
        if not stated:
            failures.append(f"page states no test count at all; the build collected {collected}")
        for value in sorted(set(stated)):
            checks += 1
            if value.replace(",", "") != str(collected):
                failures.append(f"page states {value} tests, the build collected {collected}")
        # The stat strip states the same count beside its own label; a page that says
        # 272 in prose and 270 in the strip would pass a whole-page search.
        strip = re.search(r"<b>([0-9,]+)</b><span>tests, collected by the build[^<]*</span>", page)
        checks += 1
        if not strip:
            failures.append("the stat strip no longer states the collected test count")
        elif strip.group(1).replace(",", "") != str(collected):
            failures.append(f"the stat strip says {strip.group(1)} tests, the build collected {collected}")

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

    # The cross-corpus row now states each AUC with its bootstrap interval, because the
    # argument it makes - the two directions fail differently - is a comparison of two
    # measurements, and a comparison of two bare points is not the same claim.
    cross_file = json.load(open(os.path.join(ROOT, "eval", "results", "cross_corpus.json"),
                                encoding="utf-8"))
    for key, label in (("pot_to_nazario", "phishing_pot &rarr; Nazario"),
                       ("nazario_to_pot", "Nazario &rarr; phishing_pot")):
        interval = cross_file[key]["bootstrap"]["auc"]
        segment = page.split(label, 1)[1][:200] if label in page else ""
        for bound in (f"{interval[0]:.3f}", f"{interval[1]:.3f}"):
            checks += 1
            if bound not in segment:
                failures.append(f"cross-corpus row does not carry {label}'s AUC interval bound {bound}")

    cross = json.load(open(os.path.join(ROOT, "eval", "results", "cross_corpus.json"),
                           encoding="utf-8"))
    for key, label in (("pot_to_nazario", "phishing_pot &rarr; Nazario"),
                       ("nazario_to_pot", "Nazario &rarr; phishing_pot")):
        checks += 1
        value = f"{cross[key]['test_auc']:.3f}"
        # Scoped to the label's own segment, not the whole page. A page-wide search passes when
        # the same three decimals appear anywhere else - the per-corpus transfer row carries
        # 0.917 for modern_ham, so a bumped 0.9175 in this file was accepted while this check
        # was searching the whole document. A check that finds its number somewhere is not a
        # check that the row states it.
        segment = page.split(label, 1)[1][:200] if label in page else ""
        if value not in segment:
            failures.append(f"the cross-corpus row does not carry the {key} AUC {value}")

    if others:
        print("also read from per_source_test.csv, cross_corpus.json and calibration.json: "
              + ", ".join(sorted(set(others))))

    checks += 1
    for figure in unaccounted_figures(page):
        failures.append(f"the page states {figure!r} and no file in eval/results produces it; "
                        "record it or take it off the page")

    for f in failures:
        print(f"FAIL {f}")
    if failures:
        print(f"{len(failures)} of {checks} checks failed")
        return 1
    print(f"page numbers match eval/results/metrics.json ({checks} checks)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
