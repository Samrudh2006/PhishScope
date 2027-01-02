"""Every published number that a refit moves, with the results field it comes from.

The failure this exists for: a refit moves twenty numbers across README.md and
docs/index.html, nothing can produce the new ones, and the only way to land it is to
hand-edit each cell until the guards stop complaining. That loop is where tonight's
wrong numbers came from - a truncated paragraph, a "None ms", a count that belonged
to a different denominator.

So each cell is defined once, here: the file it lives in, a pattern that matches the
rendered text whatever it currently says, and a template filled from the results
files. `scripts/render_published_numbers.py` applies them.

Two rules, both learned the hard way:

* a missing field raises, naming the field and the file. A generator that writes an
  empty string or a zero is worse than a hand edit, because nobody re-reads generated
  text.
* the formatting lives in FORMATS, not in the templates, so one place decides that a
  recall is three decimals and a rate is two with a percent sign. tests/
  test_published_numbers.py pins the rendering of a fixed fixture, which is the only
  way a formatting change shows up as a diff instead of as a plausible page.
"""

from __future__ import annotations

import csv
import json
import os

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def _read(rel):
    path = os.path.join(ROOT, rel)
    if not os.path.exists(path):
        raise SystemExit("published_numbers: %s is missing" % rel)
    with open(path, encoding="utf-8") as fh:
        return json.load(fh)


def _field(document, dotted, source):
    node = document
    for part in dotted.split("."):
        if isinstance(node, list):
            node = node[int(part)]
        elif isinstance(node, dict) and part in node:
            node = node[part]
        else:
            raise SystemExit(
                "published_numbers: %s has no field %r - the template needs it, so "
                "nothing was written" % (source, dotted))
    return node


def _csv(rel):
    with open(os.path.join(ROOT, rel), newline="", encoding="utf-8") as fh:
        return list(csv.DictReader(fh))


def _per_source():
    path = os.path.join(ROOT, "eval", "results", "per_source_test.csv")
    with open(path, newline="", encoding="utf-8") as fh:
        return {row["source"]: row for row in csv.DictReader(fh)}


FORMATS = {
    "rate3": lambda v: "%.3f" % float(v),
    "rate4": lambda v: "%.4f" % float(v),
    "pct1": lambda v: "%.1f%%" % (100 * float(v)),
    "pct2": lambda v: "%.2f%%" % (100 * float(v)),
    # docs/METHOD.md states the ablation's modern-ham flag rate as a whole percent
    # ("flagging 27% of modern list mail"), so the cell that states it needs one too.
    "pct0": lambda v: "%.0f%%" % (100 * float(v)),
    # Trailing zeros are dropped, so a capture median of 1.50 reads "1.5 ms" - the
    # form scripts/check_readme_claims.py derives from the same file. Two guards
    # disagreeing about a string is a formatting decision, and it belongs here.
    "ms2": lambda v: ("%.2f" % float(v)).rstrip("0").rstrip(".") + " ms",
    # check_readme_claims renders the slowest message as "8.0 ms", so the cell that states it
    # has to use the same precision or the guard and the generator disagree about the string.
    "ms1": lambda v: "%.1f ms" % float(v),
    # A per-KB cost keeps two decimals: 0.08 must not render as 0.1, because the sentence
    # compares it with a browser figure that would then look like a different quantity.
    "ms2b": lambda v: "%.2f ms" % float(v),
    # A floor measured in milliseconds but stated in seconds: 1140 ms reads as 1.1 s, and the page
    # says "about" because the subtraction behind it is rounded.
    "s1": lambda v: "%.1f s" % (float(v) / 1000.0),
    "count": lambda v: "{:,}".format(int(v)),
    # The per-link cost is quoted to three decimals in the README, so the cell that states it
    # has to keep them: 0.291 must not render as 0.29.
    "ms3": lambda v: "%.3f" % float(v),
    "int": lambda v: "%d" % int(v),
    # A fitted threshold as the model file holds it: 49.5, not the 50 the engine compares
    # against. Trailing zeros dropped, so 47.0 reads 47.
    "fit": lambda v: ("%.1f" % float(v)).rstrip("0").rstrip("."),
}


def values():
    """Every name a template may use, formatted, from the committed results files."""
    metrics = _read("eval/results/metrics.json")
    speed = _read("eval/results/engine_speed.json")
    url_cost = _read("eval/results/url_cost.json")
    sources = _per_source()
    scan = _read("eval/results/console_scan_speed.json")
    runtime = _read("eval/results/runtime_start.json")

    pooled = metrics["test_pooled"]
    modern = metrics["test_modern_slice"]
    held = speed["held_out"]
    captured = speed

    v = {
        "precision3": FORMATS["rate3"](_field(metrics, "test_pooled.precision", "metrics.json")),
        "recall3": FORMATS["rate3"](_field(metrics, "test_pooled.recall", "metrics.json")),
        "recall4": FORMATS["rate4"](_field(metrics, "test_pooled.recall", "metrics.json")),
        "f13": FORMATS["rate3"](_field(metrics, "test_pooled.f1", "metrics.json")),
        "auc3": FORMATS["rate3"](_field(metrics, "test_pooled.roc_auc", "metrics.json")),
        "threshold": FORMATS["int"](_field(metrics, "test_pooled.threshold", "metrics.json")),
        # The fitted lines themselves, not the applied cutoff: docs/METHOD.md states the
        # policy in the model's own numbers ("the fitted line") and the page states the
        # integer the engine compares against. Two different numbers, one source.
        "fit_malicious": FORMATS["fit"](_field(metrics, "model.thresholds.malicious", "metrics.json")),
        "fit_suspicious": FORMATS["fit"](_field(metrics, "model.thresholds.suspicious", "metrics.json")),
        "ham_pct": FORMATS["pct2"](pooled["ham_false_positive_rate"]),
        "ham_count": FORMATS["count"](pooled.get("ham_flagged") if pooled.get("ham_flagged") is not None
                                      else _missing("metrics.json", "test_pooled.ham_flagged")),
        "ham_total": FORMATS["count"](_field(metrics, "test_pooled.ham", "metrics.json")),
        "modern_precision3": FORMATS["rate3"](modern["precision"]),
        "modern_recall3": FORMATS["rate3"](modern["recall"]),
        "modern_ham_pct": FORMATS["pct2"](modern["ham_false_positive_rate"]),
        # The README's per-link sentence was hand-typed and drifted from the file when the cost
        # was re-measured; check_readme_claims caught it. It is generated now.
        "url_cost_ms": FORMATS["ms3"](_field(url_cost, "ms_per_link_median", "url_cost.json")),
        # The console's own cost, from the two points in console_scan_speed.json. The page states
        # the fit rather than a multiplier, because a reader can apply "3.6 ms plus 0.16 ms per KB"
        # to their own message and cannot apply "2.5x" to anything.
        # The two floors of the warm start, from the record that checks its own arithmetic.
        "runtime_pyodide_floor": FORMATS["s1"](_field(runtime, "floors.inside_pyodide_ms", "runtime_start.json")),
        "runtime_import_floor": FORMATS["ms2"](_field(runtime, "floors.engine_imports_ms", "runtime_start.json")),
        "scan_browser_fixed": FORMATS["ms1"](_field(scan, "fit.browser_fixed_ms", "console_scan_speed.json")),
        "scan_browser_per_kb": FORMATS["ms2b"](_field(scan, "fit.browser_ms_per_kb", "console_scan_speed.json")),
        "scan_native_fixed": FORMATS["ms1"](_field(scan, "fit.native_fixed_ms", "console_scan_speed.json")),
        "scan_native_per_kb": FORMATS["ms2b"](_field(scan, "fit.native_ms_per_kb", "console_scan_speed.json")),
        "capture_median": FORMATS["ms2"](captured["median_ms"]),
        "capture_p95": FORMATS["ms2"](captured["p95_ms"]),
        "capture_max": FORMATS["ms1"](captured["max_ms"]),
        "held_median": FORMATS["ms2"](held["median_ms"]),
        "held_p95": FORMATS["ms2"](held["p95_ms"]),
        "held_p99": FORMATS["ms2"](held["p99_ms"]),
        "held_out": FORMATS["count"](_field(metrics, "test_pooled.n", "metrics.json")),
        "accuracy3": FORMATS["rate3"](_field(metrics, "test_pooled.accuracy", "metrics.json")),
        "spam_pct": FORMATS["pct1"](_field(metrics, "test_pooled.spam_detection_rate", "metrics.json")),
        # The header's alt text states both cross-corpus directions, so they come from the
        # file that measured them rather than from the sentence someone last typed.
        "xcorpus_pot_to_nazario": FORMATS["rate3"](_read("eval/results/cross_corpus.json")["pot_to_nazario"]["test_auc"]),
        "xcorpus_nazario_to_pot": FORMATS["rate3"](_read("eval/results/cross_corpus.json")["nazario_to_pot"]["test_auc"]),
    }

    for source, key in (("phishing_pot", "ps_pot"), ("nazario_0", "ps_0"), ("nazario_1", "ps_1"),
                        ("nazario_2", "ps_2"), ("nazario_3", "ps_3"), ("nazario_2005", "ps_2005")):
        if source not in sources:
            raise SystemExit("published_numbers: per_source_test.csv has no row for %r" % source)
        v[key] = FORMATS["rate3"](sources[source]["recall"])

    counts = [int(row["n"]) for row in sources.values()]
    v["ps_max_n"] = FORMATS["count"](max(counts))
    v["ps_min_n"] = FORMATS["count"](min(counts))

    small = sources["nazario_2005"]
    v["ps2005_flag"] = FORMATS["int"](small["tp"])
    v["ps2005_n"] = FORMATS["int"](small["n"])
    v["ps2005_lo"] = FORMATS["rate3"](small["recall_ci_low"])
    v["ps2005_hi"] = FORMATS["rate3"](small["recall_ci_high"])

    for source, key in (("spamassassin_easy_ham", "ham_easy"), ("spamassassin_easy_ham_2", "ham_easy2"),
                        ("modern_ham", "ham_modern"), ("spamassassin_hard_ham", "ham_hard")):
        row = sources[source]
        v[key + "_pct"] = FORMATS["pct2"](row["fp_rate"])
        v[key + "_fp"] = FORMATS["int"](row["fp"])
        v[key + "_n"] = FORMATS["int"](row["n"])
    tests = _read("eval/results/test_count.json")
    v["tests_count"] = FORMATS["count"](_field(tests, "count", "test_count.json"))
    v["ham_hard_lo"] = FORMATS["pct1"](sources["spamassassin_hard_ham"]["fp_rate_ci_low"])
    v["ham_hard_hi"] = FORMATS["pct1"](sources["spamassassin_hard_ham"]["fp_rate_ci_high"])

    # The body-vocabulary negative result in docs/METHOD.md. It went stale the way these
    # numbers do: a re-run on the deduped corpus moved pot->nazario body AUC from 0.456 to
    # 0.410, README recorded the change, and METHOD kept quoting the old value as the
    # current one - so the page argued its own point with a superseded number.
    ablation = _read("eval/results/baseline_ablation.json")
    v["abl_body_auc"] = FORMATS["rate3"](
        _field(ablation, "cross_corpus.pot_to_nazario.body.roc_auc", "baseline_ablation.json"))
    v["abl_body_f1"] = FORMATS["rate3"](
        _field(ablation, "cross_corpus.pot_to_nazario.body.f1", "baseline_ablation.json"))
    v["abl_body_f1_within"] = FORMATS["rate3"](
        _field(ablation, "views.body.f1", "baseline_ablation.json"))
    v["abl_body_modern_pct"] = FORMATS["pct0"](
        _field(ablation, "modern_ham_false_positive_rate.body.rate", "baseline_ablation.json"))
    v["abl_body_other_auc"] = FORMATS["rate3"](
        _field(ablation, "cross_corpus.nazario_to_pot.body.roc_auc", "baseline_ablation.json"))
    v["abl_body_other_f1"] = FORMATS["rate3"](
        _field(ablation, "cross_corpus.nazario_to_pot.body.f1", "baseline_ablation.json"))
    v["abl_modern_n"] = FORMATS["count"](
        _field(ablation, "modern_rows", "baseline_ablation.json"))

    # The cutoff sweep rows. They cite eval/results/sweep_test.csv in their own source cell and
    # still drifted from it, which is the shape a source cell is supposed to prevent: the citation
    # was right and the numbers beside it were from an older sweep.
    sweep = {row["threshold"]: row for row in _csv("eval/results/sweep_test.csv")}
    for threshold in ("45", "55"):
        row = sweep.get(threshold) or _missing("sweep_test.csv", "threshold " + threshold)
        v["sweep_%s_prec" % threshold] = FORMATS["rate3"](row["precision"])
        v["sweep_%s_rec" % threshold] = FORMATS["rate3"](row["recall"])
        v["sweep_%s_f1" % threshold] = FORMATS["rate3"](row["f1"])

    # The cross-corpus row: four measurements per direction, two files. It was hand-typed
    # until the corpus correction moved all eight and the page kept stating the old fit -
    # 13.0% and 3.4% recall at 1% FP where the corrected corpus gives 17.4% and 4.4%.
    cross = _read("eval/results/cross_corpus.json")
    cal = _read("eval/results/calibration.json")
    for name, key in (("pot_naz", "pot_to_nazario"), ("naz_pot", "nazario_to_pot")):
        lo, hi = _field(cross, "%s.bootstrap.auc" % key, "cross_corpus.json")
        v["xc_%s_auc" % name] = FORMATS["rate3"](_field(cross, "%s.test_auc" % key, "cross_corpus.json"))
        v["xc_%s_lo" % name] = FORMATS["rate3"](lo)
        v["xc_%s_hi" % name] = FORMATS["rate3"](hi)
        v["xc_%s_rec" % name] = FORMATS["pct1"](
            _field(cal, "%s.recall_at_fpr_1pct" % key, "calibration.json"))
        for col in ("precision", "recall", "f1"):
            v["xc_%s_%s" % (name, col[:4])] = FORMATS["rate3"](
                _field(cross, "%s.test.%s" % (key, col), "cross_corpus.json"))
    # The per-corpus transfer row: 24 cells and the two things the pooled row hides. The worst
    # cell is named rather than computed by search, because a page that quotes "the worst cell"
    # has to say which one it is; the check that reconciles the record would otherwise let a
    # different cell become the worst and the page would go on quoting this one.
    tm = _read("eval/results/transfer_matrix.json")
    worst = "cells.phishing_pot__spamassassin_hard_ham"
    v["tm_worst_auc"] = FORMATS["rate3"](_field(tm, worst + ".test_auc", "transfer_matrix.json"))
    lo, hi = _field(tm, worst + ".bootstrap.auc", "transfer_matrix.json")
    v["tm_worst_lo"], v["tm_worst_hi"] = FORMATS["rate3"](lo), FORMATS["rate3"](hi)
    v["tm_worst_f1"] = FORMATS["rate3"](_field(tm, worst + ".test.f1", "transfer_matrix.json"))
    for key, name in (("spamassassin_hard_ham", "hard"), ("spamassassin_easy_ham", "easy"),
                      ("spamassassin_easy_ham_2", "easy2"), ("modern_ham", "modern")):
        v["tm_ham_" + name] = FORMATS["rate3"](
            _field(tm, "ham_source_means." + key, "transfer_matrix.json"))
    thin = "cells.nazario_2005__spamassassin_easy_ham"
    v["tm_thin_f1"] = FORMATS["rate3"](_field(tm, thin + ".test.f1", "transfer_matrix.json"))
    lo, hi = _field(tm, thin + ".bootstrap.f1", "transfer_matrix.json")
    v["tm_thin_lo"], v["tm_thin_hi"] = FORMATS["rate3"](lo), FORMATS["rate3"](hi)
    return v


def _missing(source, field):
    raise SystemExit("published_numbers: %s has no field %r - the template needs it, so "
                     "nothing was written" % (source, field))


# (file, pattern, template). The pattern matches the rendered text whatever it says,
# so the same cell can be re-rendered after any refit.
CELLS = [
    # The limits sentence: what the wait is made of, and which part of it nobody can fix. Both
    # numbers are floors derived in eval/results/runtime_start.json, and check_runtime_start
    # refuses a floor that does not follow from the measurement beside it.
    ("docs/console.html",
     r"Of the wait before the first verdict, about \d+\.\d s is inside the Python runtime and about "
     r"\d+ ms is the engine's own imports compiling; neither goes away with a cache",
     "Of the wait before the first verdict, about {runtime_pyodide_floor} is inside the Python "
     "runtime and about {runtime_import_floor} is the engine's own imports compiling; neither "
     "goes away with a cache"),
    # The console's speed sentence. It said nothing about the engine's cost before, so a reader
    # could not tell whether the tab was fast and the start slow, or the reverse. Both halves of
    # the fit come from the record, and the browser figure is the stable half of that measurement.
    ("docs/console.html",
     r"A scan costs about \d+\.\d ms plus \d+\.\d{2} ms per KB of message in this tab, against "
     r"about \d+\.\d ms plus \d+\.\d{2} ms per KB for the same engine running natively",
     "A scan costs about {scan_browser_fixed} plus {scan_browser_per_kb} per KB of message in this "
     "tab, against about {scan_native_fixed} plus {scan_native_per_kb} per KB for the same engine "
     "running natively"),
    ("README.md", r"\| \*\*0\.\d+\*\* on the 5,112-message held-out split",
     "| **{precision3}** on the 5,112-message held-out split"),
    ("README.md", r"\| \*\*\d+\.\d+%\*\*, [\d,]+ of [\d,]+ ham messages",
     "| **{ham_pct}**, {ham_count} of {ham_total} ham messages"),
    ("README.md", r"\d\.\d{4} on 5,112 held-out messages with a \d+\.\d+% ham false-positive rate",
     "{recall4} on 5,112 held-out messages with a {ham_pct} ham false-positive rate"),
    ("README.md", r"\| \*\*\d+ \(shipped\)\*\* \| \*\*0\.\d+\*\* \| \*\*0\.\d+\*\* \| \*\*0\.\d+\*\* \|",
     "| **{threshold} (shipped)** | **{precision3}** | **{recall3}** | **{f13}** |"),
    ("README.md", r"\| F1 \(`test_pooled\.f1`\) \| \d\.\d+ \|", "| F1 (`test_pooled.f1`) | {f13} |"),
    ("README.md",
     r"phishing_pot 0\.\d+, Nazario #0 0\.\d+, #1 0\.\d+, #2 0\.\d+, #3 0\.\d+, 2005 0\.\d+\.",
     "phishing_pot {ps_pot}, Nazario #0 {ps_0}, #1 {ps_1}, #2 {ps_2}, #3 {ps_3}, 2005 {ps_2005}."),
    ("README.md", r"the slices run from [\d,]+ messages to [\d,]+(?:, so| so)",
     "the slices run from {ps_max_n} messages to {ps_min_n}, so"),
    ("README.md",
     r"nazario_2005's 0\.\d+ is \d+ of \d+ messages, 95% CI 0\.\d+ to 0\.\d+",
     "nazario_2005's {ps_2005} is {ps2005_flag} of {ps2005_n} messages, 95% CI {ps2005_lo} to {ps2005_hi}"),
    ("README.md",
     r"`easy_ham` \d+\.\d+%, `easy_ham_2` \d+\.\d+%, `modern_ham` \d+\.\d+% \(\d+ of \d+ held-out 2024-2026 list messages\), `hard_ham` \d+\.\d+% \(95% CI \d+\.\d+% to \d+\.\d+%, \d+ of \d+\)",
     "`easy_ham` {ham_easy_pct}, `easy_ham_2` {ham_easy2_pct}, `modern_ham` {ham_modern_pct} "
     "({ham_modern_fp} of {ham_modern_n} held-out 2024-2026 list messages), `hard_ham` "
     "{ham_hard_pct} (95% CI {ham_hard_lo} to {ham_hard_hi}, {ham_hard_fp} of {ham_hard_n})"),
    ("README.md", r"a median of [\d.]+ ms each \(p95 [\d.]+ ms, slowest [\d.]+ ms\)",
     "a median of {capture_median} each (p95 {capture_p95}, slowest {capture_max})"),
    ("README.md", r"the median is [\d.]+ ms, the 95th percentile is [\d.]+ ms, the 99th is [\d.]+ ms",
     "the median is {held_median}, the 95th percentile is {held_p95}, the 99th is {held_p99}"),
    # The two places the page states the held-out cost. They were typed by hand before,
    # which is why a timing re-run left the page claiming 1.87 and 19.75 against a file
    # that said 1.57 and 17.86 - the exact drift a generator exists to prevent.
    # The README alt text: the same seven figures the header draws, in a sentence a reader who
    # cannot see the image is given instead. check_ham_fp_count reads the ham count and rate out
    # of it, and check_header_svg requires the figures to be there, so it is a published table
    # in prose form and belongs to the generator like the rest.
    ("README.md",
     r"precision \d\.\d+ on [\d,]+ messages, \d+\.\d+% of ham flagged \(\d[\d,]* of [\d,]+\), "
     r"cross-corpus AUC \d\.\d+ one way and \d\.\d+ the other, against \d\.\d+ in-corpus",
     "precision {precision3} on {held_out} messages, {ham_pct} of ham flagged ({ham_count} of "
     "{ham_total}), cross-corpus AUC {xcorpus_nazario_to_pot} one way and "
     "{xcorpus_pot_to_nazario} the other, against {auc3} in-corpus"),
    # Numbers stated twice on a page must come from one source or the two drift and only
    # one gets updated: the README's metrics rows, the page's spam sentence and its
    # ham-slice row.
    # Anchored to the row it is for. Unanchored, this pattern matched every cell shaped
    # "N.N% (X of Y)" on the page, so the comparison table's modern_ham cells - which belong to
    # the ablation's 581-row slice - were rewritten with the pooled ham rate and count. The
    # table then disagreed with the prose under it and with docs/METHOD.md, and a hand
    # correction was undone by the next --write, which is how a generator hides a fault.
    ("README.md",
     r"\| Ham false-positive rate \(`test_pooled\.ham_false_positive_rate`\) \| "
     r"\d+\.\d+% \(\d[\d,]* of [\d,]+\) \|",
     "| Ham false-positive rate (`test_pooled.ham_false_positive_rate`) | "
     "{ham_pct} ({ham_count} of {ham_total}) |"),
    ("README.md",
     r"\| Spam caught at the phishing threshold \(`test_pooled\.spam_detection_rate`\) \| \d+\.\d+% \|",
     "| Spam caught at the phishing threshold (`test_pooled.spam_detection_rate`) | {spam_pct} |"),
    # The mechanisms row and the cutoff sentence stated the model's own boundary and the integer
    # cutoff by hand, and both were a refit behind: 49.5 and 50 while the model ships 50.5 and 51.
    ("docs/index.html", r"flag_threshold (?:&middot;|·) \d+\.\d+ (?:&rarr;|→) \d+",
     "flag_threshold &middot; {fit_malicious} &rarr; {threshold}"),
    ("docs/index.html", r"the model's own boundary is \d+\.\d+ and scores are integers",
     "the model's own boundary is {fit_malicious} and scores are integers"),
    ("README.md", r"about \d+\.\d+ ms per link in CPython",
     "about {url_cost_ms} ms per link in CPython"),
    # The chart's alt text names the shipped cutoff, and it was typed: it still read 50 after the
    # cutoff moved to 51, so a screen reader announced a number the metrics did not support.
    ("docs/index.html", r"crossing near the shipped cutoff of \d+\.", 
     "crossing near the shipped cutoff of {threshold}."),
    ("docs/index.html", r"it catches \d+\.\d+% of the spam", "it catches {spam_pct} of the spam"),
    ("docs/index.html",
     r"easy_ham \d+\.\d+%, easy_ham_2 \d+\.\d+%, modern_ham \d+\.\d+% \(\d+ of \d+\), "
     r"<b>hard_ham \d+\.\d+%</b> \(\d+ of \d+\)",
     "easy_ham {ham_easy_pct}, easy_ham_2 {ham_easy2_pct}, modern_ham {ham_modern_pct} "
     "({ham_modern_fp} of {ham_modern_n}), <b>hard_ham {ham_hard_pct}</b> "
     "({ham_hard_fp} of {ham_hard_n})"),
    # Present-tense claims about the shipped model. These read as facts a reader may act on,
    # so they are generated like the tables: a number in prose that nothing produces is the
    # class that let "precision 0.953" survive the cutoff move that made it 0.959.
    ("README.md", r"precision \d\.\d+ and recall\n", "precision {precision3} and recall\n"),
    ("README.md", r"\| Precision \(`test_pooled\.precision`\) \| \d\.\d+ \|",
     "| Precision (`test_pooled.precision`) | {precision3} |"),
    ("README.md", r"\| Recall \(`test_pooled\.recall`\) \| \d\.\d+ \|",
     "| Recall (`test_pooled.recall`) | {recall3} |"),
    ("README.md", r"\| Accuracy \(`test_pooled\.accuracy`\) \| \d\.\d+ \|",
     "| Accuracy (`test_pooled.accuracy`) | {accuracy3} |"),
    ("README.md", r"better F1 than \d\.\d+ with a lower\nfalse-positive rate than \d+\.\d+%",
     "better F1 than {f13} with a lower\nfalse-positive rate than {ham_pct}"),
    # The body-vocabulary paragraph: every number in it comes from the ablation file, so
    # the paragraph is generated rather than typed. Anchored to its sentence - "0.988" and
    # "27%" appear elsewhere on the page in other roles.
    ("docs/METHOD.md",
     r"reaching F1 \d\.\d+ within the corpus while\nflagging \d+% of modern list mail",
     "reaching F1 {abl_body_f1_within} within the corpus while\nflagging {abl_body_modern_pct} "
     "of modern list mail"),
    ("docs/METHOD.md", r"ranks at chance \(ROC AUC \d\.\d+, F1 \d\.\d+\)",
     "ranks at chance (ROC AUC {abl_body_auc}, F1 {abl_body_f1})"),
    ("docs/METHOD.md",
     r"it reaches AUC \d\.\d+ but no message clears its 0\.5 threshold \(F1 \d\.\d+\)",
     "it reaches AUC {abl_body_other_auc} but no message clears its 0.5 threshold "
     "(F1 {abl_body_other_f1})"),
    ("docs/METHOD.md", r"within-corpus \d\.\d+ is a property of one corpus",
     "within-corpus {abl_body_f1_within} is a property of one corpus"),
    ("docs/METHOD.md", r"appears in more than 1% of the \d+\n  modern messages",
     "appears in more than 1% of the {abl_modern_n}\n  modern messages"),
    # The README's two cross-corpus tables and the sentence under the first one. They were
    # hand-typed, so a corpus correction moved the files and left seven cells stating the
    # old fit - precision, recall, F1 and the AUC interval in both directions.
    ("README.md",
     r"\| phishing_pot → Nazario \| 0\.\d+ \| 0\.\d+ \| 0\.\d+ \| 0\.\d+ \[[0-9.]+, [0-9.]+\] \|",
     "| phishing_pot → Nazario | {xc_pot_naz_prec} | {xc_pot_naz_reca} | {xc_pot_naz_f1} | "
     "{xc_pot_naz_auc} [{xc_pot_naz_lo}, {xc_pot_naz_hi}] |"),
    ("README.md",
     r"\| Nazario → phishing_pot \| 0\.\d+ \| 0\.\d+ \| 0\.\d+ \| 0\.\d+ \[[0-9.]+, [0-9.]+\] \|",
     "| Nazario → phishing_pot | {xc_naz_pot_prec} | {xc_naz_pot_reca} | {xc_naz_pot_f1} | "
     "{xc_naz_pot_auc} [{xc_naz_pot_lo}, {xc_naz_pot_hi}] |"),
    ("README.md",
     r"\| phishing_pot → Nazario \| 0\.\d+ \| 0\.\d+ \| 0\.\d+ \| \*\*0\.\d+\*\* \|",
     "| phishing_pot → Nazario | {xc_pot_naz_f1} | {xc_pot_naz_auc} | 0.003 | **0.989** |"),
    ("README.md",
     r"\| Nazario → phishing_pot \| 0\.\d+ \| 0\.\d+ \| \*\*0\.\d+\*\* \| \*\*0\.\d+\*\* \|",
     "| Nazario → phishing_pot | {xc_naz_pot_f1} | {xc_naz_pot_auc} | **0.652** | **0.999** |"),
    ("README.md",
     r"\d+\.\d% and \d+\.\d% recall at 1% false positives",
     "{xc_pot_naz_rec} and {xc_naz_pot_rec} recall at 1% false positives"),
    ("README.md",
     r"ranking is stronger \(AUC 0\.\d+, \d+\.\d% of the Nazario phishing caught at 1% false positives\)",
     "ranking is stronger (AUC {xc_pot_naz_auc}, {xc_pot_naz_rec} of the Nazario phishing caught "
     "at 1% false positives)"),
    ("README.md",
     r"AUC 0\.\d+, \d+\.\d% recall at 1% false positives, and the best F1 it reaches is "
     r"0\.\d+, which means flagging nearly everything",
     "AUC {xc_naz_pot_auc}, {xc_naz_pot_rec} recall at 1% false positives, and the best F1 it "
     "reaches is {xc_naz_pot_f1}, which means flagging nearly everything"),
    # The per-corpus transfer row: the worst cell with its interval and its F1, the four ham-side
    # means, and the thin source whose threshold does not travel.
    ("docs/index.html",
     r"worst cell <b>\d\.\d+</b> \[\d\.\d+, \d\.\d+\] \(phishing_pot against hard_ham, "
     r"F1 still \d\.\d+\); mean AUC by ham source: hard_ham <b>\d\.\d+</b>, easy_ham "
     r"\d\.\d+, easy_ham_2 \d\.\d+, modern_ham \d\.\d+; nazario_2005 \(45 messages\) "
     r"F1 <b>\d\.\d+</b> \[\d\.\d+, \d\.\d+\] against easy_ham",
     "worst cell <b>{tm_worst_auc}</b> [{tm_worst_lo}, {tm_worst_hi}] (phishing_pot against "
     "hard_ham, F1 still {tm_worst_f1}); mean AUC by ham source: hard_ham <b>{tm_ham_hard}</b>, "
     "easy_ham {tm_ham_easy}, easy_ham_2 {tm_ham_easy2}, modern_ham {tm_ham_modern}; nazario_2005 "
     "(45 messages) F1 <b>{tm_thin_f1}</b> [{tm_thin_lo}, {tm_thin_hi}] against easy_ham"),
    # The cross-corpus row, all eight numbers from cross_corpus.json and calibration.json.
    ("docs/index.html",
     r"phishing_pot &rarr; Nazario: AUC \d\.\d+ \[\d\.\d+, \d\.\d+\], "
     r"<b>\d+\.\d%</b> recall at 1% FP; Nazario &rarr; phishing_pot: AUC "
     r"<b>\d\.\d+</b> \[\d\.\d+, \d\.\d+\], <b>\d+\.\d%</b> recall at 1% FP",
     "phishing_pot &rarr; Nazario: AUC {xc_pot_naz_auc} [{xc_pot_naz_lo}, {xc_pot_naz_hi}], "
     "<b>{xc_pot_naz_rec}</b> recall at 1% FP; Nazario &rarr; phishing_pot: AUC "
     "<b>{xc_naz_pot_auc}</b> [{xc_naz_pot_lo}, {xc_naz_pot_hi}], "
     "<b>{xc_naz_pot_rec}</b> recall at 1% FP"),
    # Three more places the cross-corpus numbers appear. The stat card carried bootstrap
    # intervals that no results file produces, so it states the point values the calibration
    # file owns instead; the chart's alt text is a published table in prose form; and the
    # "what it gets wrong" list stated an AUC and a precision, only one of which any file
    # carries - so it now states the one that is measured.
    ("docs/index.html",
     r"\d+\.\d% / \d+\.\d% recall at 1% FP",
     "{xc_pot_naz_rec} / {xc_naz_pot_rec} recall at 1% FP"),
    ("docs/index.html",
     r"ROC AUC as three points: \d\.\d+ in corpus, \d\.\d+ phishing_pot to Nazario, "
     r"\d\.\d+ Nazario to phishing_pot",
     "ROC AUC as three points: {auc3} in corpus, {xc_pot_naz_auc} phishing_pot to Nazario, "
     "{xc_naz_pot_auc} Nazario to phishing_pot"),
    ("docs/index.html",
     r"Nazario &rarr; phishing_pot is AUC \d\.\d+: the ranking survives less than half as "
     r"well, and the cutoff fitted on the other corpus does not travel at all\.",
     "Nazario &rarr; phishing_pot is AUC {xc_naz_pot_auc}: the ranking survives less than "
     "half as well, and the cutoff fitted on the other corpus does not travel at all."),
    ("README.md",
     r"\| PhishScope \(rules \+ fitted weights\) \| 0\.\d+ \| 0\.\d+ \|",
     "| PhishScope (rules + fitted weights) | {f13} | {auc3} |"),
    ("README.md", r"\| 45 \| 0\.\d+ \| 0\.\d+ \| 0\.\d+ \| `eval/results/sweep_test\.csv` \|",
     "| 45 | {sweep_45_prec} | {sweep_45_rec} | {sweep_45_f1} | `eval/results/sweep_test.csv` |"),
    ("README.md", r"\| 55 \| 0\.\d+ \| 0\.\d+ \| 0\.\d+ \| `eval/results/sweep_test\.csv` \|",
     "| 55 | {sweep_55_prec} | {sweep_55_rec} | {sweep_55_f1} | `eval/results/sweep_test.csv` |"),
    # The hard_ham count, stated in the page's limits list and its evidence row. It is a count of
    # messages, so it moves when a rule stops flagging one, and nothing owned it.
    ("docs/index.html",
     r"hard_ham is the weakest slice at \d+\.\d+% \(\d+ of \d+, 95% CI [\d.]+% to [\d.]+%\)",
     "hard_ham is the weakest slice at {ham_hard_pct} ({ham_hard_fp} of {ham_hard_n}, 95% CI "
     "{ham_hard_lo} to {ham_hard_hi})"),
    ("docs/index.html", r"<b>hard_ham \d+\.\d+%</b> \(\d+ of \d+\)",
     "<b>hard_ham {ham_hard_pct}</b> ({ham_hard_fp} of {ham_hard_n})"),
    ("docs/index.html", r"hard_ham \d+\.\d+% &middot; \d+ of \d+",
     "hard_ham {ham_hard_pct} &middot; {ham_hard_fp} of {ham_hard_n}"),
    # The same slice, stated twice in the same README paragraph: once in the per-source list and
    # again in the sentence that draws the conclusion from it.
    ("README.md",
     r"slice is still the weakest: \d+ of \d+ messages \(\d+\.\d+%\) score above the malicious line",
     "slice is still the weakest: {ham_hard_fp} of {ham_hard_n} messages ({ham_hard_pct}) score "
     "above the malicious line"),
    # The README's test count, which check_test_count reads directly.
    ("README.md", r"\*\*\d+ tests\*\*, CI green",
     "**{tests_count} tests**, CI green"),
    # The roadmap promised the lexical model "would earn its place", which the ablation above
    # contradicts. Same fields as the METHOD paragraph, so the two cannot disagree again.
    ("README.md",
     r"reaches F1 \d\.\d+ inside phishing_pot,\n  then ranks at chance across corpora "
     r"\(AUC \d\.\d+, F1 \d\.\d+\)",
     "reaches F1 {abl_body_f1_within} inside phishing_pot,\n  then ranks at chance across "
     "corpora (AUC {abl_body_auc}, F1 {abl_body_f1})"),
    ("docs/METHOD.md", r"Thresholds: malicious >= \d+(?:\.\d+)?, suspicious >= \d+(?:\.\d+)?",
     "Thresholds: malicious >= {fit_malicious}, suspicious >= {fit_suspicious}"),
    ("docs/index.html", r"a median of [\d.]+ ms of engine time",
     "a median of {capture_median} of engine time"),
    ("docs/index.html", r"p95 [\d.]+ ms over the 92 real messages", "p95 {capture_p95} over the 92 real messages"),
    ("docs/index.html", r"[\d.]+ ms median, [\d.]+ ms at p95",
     "{held_median} median, {held_p95} at p95"),
    ("docs/index.html", r"the median is [\d.]+ ms with a slowest 5% of [\d.]+ ms",
     "the median is {held_median} with a slowest 5% of {held_p95}"),
    ("docs/index.html", r"precision <b>0\.\d+</b>, recall <b>0\.\d+</b>, F1 \d\.\d+, ROC AUC \d\.\d+",
     "precision <b>{precision3}</b>, recall <b>{recall3}</b>, F1 {f13}, ROC AUC {auc3}"),
    ("docs/index.html", r"precision <b>0\.\d+</b>, recall <b>0\.\d+</b>, ham flagged \d+\.\d+%",
     "precision <b>{modern_precision3}</b>, recall <b>{modern_recall3}</b>, ham flagged {modern_ham_pct}"),
    ("docs/index.html",
     r"\d+ tests\. Measured on a held-out split of 5,112 real messages: precision 0\.\d+, recall 0\.\d+, \d+\.\d+% of ham flagged\.",
     "{tests_count} tests. Measured on a held-out split of 5,112 real messages: precision {precision3}, "
     "recall {recall3}, {ham_pct} of ham flagged."),
    ("docs/index.html", r"<b>\d+</b><span>tests, collected by the build[^<]*</span>",
     "<b>{tests_count}</b><span>tests, collected by the build in the "
     "full-dependency environment</span>"),
    ("docs/index.html", r"<b>0\.\d+</b><span>precision at the shipped cutoff</span>",
     "<b>{precision3}</b><span>precision at the shipped cutoff</span>"),
    ("docs/index.html", r"<b>\d+\.\d+%</b><span>of ham flagged</span>",
     "<b>{ham_pct}</b><span>of ham flagged</span>"),
    ("docs/index.html", r"<span>Precision</span><b>0\.\d+</b>",
     "<span>Precision</span><b>{precision3}</b>"),
    ("docs/index.html", r"<span>Recall</span><b>0\.\d+</b>",
     "<span>Recall</span><b>{recall3}</b>"),
    ("docs/index.html", r"<span>Ham flagged</span><b>\d+\.\d+%</b>",
     "<span>Ham flagged</span><b>{ham_pct}</b>"),
    ("docs/index.html", r"<span>Cutoff</span><b>\d+</b>",
     "<span>Cutoff</span><b>{threshold}</b>"),
    ("docs/index.html",
     r"phishing_pot 0\.\d+, Nazario #0 0\.\d+, #1 0\.\d+, #2 0\.\d+, #3 0\.\d+, 2005 0\.\d+",
     "phishing_pot {ps_pot}, Nazario #0 {ps_0}, #1 {ps_1}, #2 {ps_2}, #3 {ps_3}, 2005 {ps_2005}"),
]
