"""The published-number renderer: formatting is pinned here, not by the page guards.

The page guards check the rendered numbers against the results files, which catches a
wrong cell. They do not catch a renderer that computes the right value and formats it
wrongly - "0.9" where the page needs "0.935", or "1.9%" where it needs "1.90%". So
this file fixes a small values dict and asserts the exact strings that come out, which
makes a formatting or rounding change show up as a diff instead of as a page that
still looks plausible.

The second test covers the other failure the renderer must not have: a template that
needs a field the results file does not carry has to stop the run and name the field,
never write an empty string or a zero.
"""

from __future__ import annotations

import os
import sys
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from scripts.published_numbers import CELLS, _field  # noqa: E402
from scripts.render_published_numbers import apply_cells  # noqa: E402

FIXTURE = {
    "precision3": "0.951", "recall3": "0.935", "recall4": "0.9354", "f13": "0.943",
    # The console's speed sentence: a fixed cost and a per-KB cost, each formatted by FORMATS,
    # so the fixture pins "0.16 ms" and "0.08 ms" rather than letting a rounding change through.
    "scan_browser_fixed": "3.6 ms", "scan_browser_per_kb": "0.16 ms",
    # The two floors of the console's warm start, one in seconds and one in milliseconds.
    "runtime_pyodide_floor": "1.1 s", "runtime_import_floor": "379 ms",
    "scan_native_fixed": "1.3 ms", "scan_native_per_kb": "0.08 ms",
    "auc3": "0.972", "threshold": "47", "ham_pct": "1.49%", "ham_count": "22",
    "ham_total": "1,475", "modern_precision3": "0.998", "modern_recall3": "0.955",
    "modern_ham_pct": "2.00%", "capture_median": "1.5 ms", "capture_p95": "3.27 ms",
    "capture_max": "8.22 ms", "held_median": "1.87 ms", "held_p95": "19.75 ms",
    "held_p99": "22.38 ms", "ps_pot": "0.954", "ps_0": "0.835", "ps_1": "0.847",
    "ps_2": "0.812", "ps_3": "0.915", "ps_2005": "0.500", "ps_max_n": "1,721",
    # The per-corpus transfer row: the worst cell with its interval, the four ham-side means, and
    # the thin source. Pinned here so a rounding change in that row shows up as a diff.
    "tm_worst_auc": "0.729", "tm_worst_lo": "0.669", "tm_worst_hi": "0.787",
    "tm_worst_f1": "0.878", "tm_ham_hard": "0.777", "tm_ham_easy": "0.930",
    "tm_ham_easy2": "0.949", "tm_ham_modern": "0.917", "tm_thin_f1": "0.082",
    "tm_thin_lo": "0.027", "tm_thin_hi": "0.147",
    "ps_min_n": "8", "ps2005_flag": "4", "ps2005_n": "8", "ps2005_lo": "0.215",
    "ps2005_hi": "0.785", "ham_easy_pct": "1.33%", "ham_easy_fp": "10", "ham_easy_n": "751",
    "ham_easy2_pct": "0.86%", "ham_easy2_fp": "4", "ham_easy2_n": "463",
    "ham_modern_pct": "2.62%", "ham_modern_fp": "5", "ham_modern_n": "191",
    "ham_hard_pct": "12.86%", "ham_hard_fp": "9", "ham_hard_n": "70",
    "ham_hard_lo": "6.9%", "ham_hard_hi": "22.7%", "tests_count": "459",
    "fit_malicious": "47.5", "fit_suspicious": "37.5", "held_out": "5,112",
    "url_cost_ms": "0.291",
    "xcorpus_nazario_to_pot": "0.649", "xcorpus_pot_to_nazario": "0.851",
    "spam_pct": "18.4%", "accuracy3": "0.922",
    "abl_body_auc": "0.410", "abl_body_f1": "0.020", "abl_body_f1_within": "0.988",
    "abl_body_modern_pct": "27%", "abl_body_other_auc": "0.956",
    "abl_body_other_f1": "0.000", "abl_modern_n": "581",
    "xc_pot_naz_auc": "0.846", "xc_pot_naz_lo": "0.831", "xc_pot_naz_hi": "0.862",
    "xc_pot_naz_rec": "17.4%", "xc_naz_pot_auc": "0.656", "xc_naz_pot_lo": "0.637",
    "xc_naz_pot_hi": "0.675", "xc_naz_pot_rec": "4.4%",
    "sweep_45_prec": "0.916", "sweep_45_rec": "0.959", "sweep_45_f1": "0.937",
    "sweep_55_prec": "0.973", "sweep_55_rec": "0.887", "sweep_55_f1": "0.928",
    "xc_pot_naz_prec": "0.896", "xc_pot_naz_reca": "0.396", "xc_pot_naz_f1": "0.549",
    "xc_naz_pot_prec": "0.718", "xc_naz_pot_reca": "0.150", "xc_naz_pot_f1": "0.249",
}

SAMPLES = [
    ("README.md", "| **0.961** on the 5,112-message held-out split",
     "| **0.951** on the 5,112-message held-out split"),
    ("README.md", "| **1.22%**, 18 of 1,475 ham messages",
     "| **1.49%**, 22 of 1,475 ham messages"),
    ("README.md", "0.9173 on 5,112 held-out messages with a 1.90% ham false-positive rate",
     "0.9354 on 5,112 held-out messages with a 1.49% ham false-positive rate"),
    ("README.md", "| **50 (shipped)** | **0.953** | **0.915** | **0.934** |",
     "| **47 (shipped)** | **0.951** | **0.935** | **0.943** |"),
    ("README.md", "| F1 (`test_pooled.f1`) | 0.935 |", "| F1 (`test_pooled.f1`) | 0.943 |"),
    ("README.md", "the slices run from 1,721 messages to 8, so the 95% interval",
     "the slices run from 1,721 messages to 8, so the 95% interval"),
    ("README.md", "a median of 1.59 ms each (p95 3.38 ms, slowest 8.41 ms)",
     "a median of 1.5 ms each (p95 3.27 ms, slowest 8.22 ms)"),
    ("docs/index.html", "precision <b>0.953</b>, recall <b>0.915</b>, F1 0.934, ROC AUC 0.975",
     "precision <b>0.951</b>, recall <b>0.935</b>, F1 0.943, ROC AUC 0.972"),
    ("docs/index.html", "precision <b>0.997</b>, recall <b>0.954</b>, ham flagged 3.33%",
     "precision <b>0.998</b>, recall <b>0.955</b>, ham flagged 2.00%"),
    ("README.md",
     "alt=\"PhishScope: precision 0.961 on 5,116 messages, 1.22% of ham flagged (18 of 1,475), "
     "cross-corpus AUC 0.700 one way and 0.800 the other, against 0.990 in-corpus\"",
     "alt=\"PhishScope: precision 0.951 on 5,112 messages, 1.49% of ham flagged (22 of 1,475), "
     "cross-corpus AUC 0.649 one way and 0.851 the other, against 0.972 in-corpus\""),
    # The body-vocabulary paragraph, which argued its point with a superseded AUC until it
    # was generated. The before-strings are the stale text it carried.
    ("docs/METHOD.md",
     "The ablation showed the body-only view reaching F1 0.991 within the corpus while\n"
     "flagging 31% of modern list mail",
     "The ablation showed the body-only view reaching F1 0.988 within the corpus while\n"
     "flagging 27% of modern list mail"),
    ("docs/METHOD.md",
     "body-only view ranks at chance (ROC AUC 0.456, F1 0.021). Fitted the other way",
     "body-only view ranks at chance (ROC AUC 0.410, F1 0.020). Fitted the other way"),
    ("docs/METHOD.md",
     "it reaches AUC 0.951 but no message clears its 0.5 threshold (F1 0.011)",
     "it reaches AUC 0.956 but no message clears its 0.5 threshold (F1 0.000)"),
    ("docs/METHOD.md",
     "The\nwithin-corpus 0.991 is a property of one corpus",
     "The\nwithin-corpus 0.988 is a property of one corpus"),
    ("docs/METHOD.md",
     "appears in more than 1% of the 540\n  modern messages",
     "appears in more than 1% of the 581\n  modern messages"),
    # The roadmap bullet that promised the lexical model would earn its place.
    ("README.md",
     "  unrestricted version is measured and not shipped: it reaches F1 0.991 inside phishing_pot,\n"
     "  then ranks at chance across corpora (AUC 0.456, F1 0.021), and its strongest surviving",
     "  unrestricted version is measured and not shipped: it reaches F1 0.988 inside phishing_pot,\n"
     "  then ranks at chance across corpora (AUC 0.410, F1 0.020), and its strongest surviving"),
    ("docs/index.html",
     "hard_ham is the weakest slice at 8.57% (6 of 70, 95% CI 4.0% to 17.5%)",
     "hard_ham is the weakest slice at 12.86% (9 of 70, 95% CI 6.9% to 22.7%)"),
    ("docs/index.html", "<b>hard_ham 8.57%</b> (6 of 70)", "<b>hard_ham 12.86%</b> (9 of 70)"),
    ("README.md", "**483 tests**, CI green", "**459 tests**, CI green"),
    ("README.md",
     "slice is still the weakest: 6 of 70 messages (8.57%) score above the malicious line",
     "slice is still the weakest: 9 of 70 messages (12.86%) score above the malicious line"),
    ("docs/index.html", "hard_ham 8.57% &middot; 6 of 70",
     "hard_ham 12.86% &middot; 9 of 70"),
    # The cutoff sweep rows, which cite their own source and had still drifted from it.
    ("README.md", "| PhishScope (rules + fitted weights) | 0.942 | 0.971 |",
     "| PhishScope (rules + fitted weights) | 0.943 | 0.972 |"),
    ("README.md", "| 45 | 0.919 | 0.958 | 0.938 | `eval/results/sweep_test.csv` |",
     "| 45 | 0.916 | 0.959 | 0.937 | `eval/results/sweep_test.csv` |"),
    ("README.md", "| 55 | 0.973 | 0.889 | 0.929 | `eval/results/sweep_test.csv` |",
     "| 55 | 0.973 | 0.887 | 0.928 | `eval/results/sweep_test.csv` |"),
    # The README's cross-corpus tables, which stated the pre-correction fit in seven cells.
    ("README.md",
     "| phishing_pot → Nazario | 0.896 | 0.269 | 0.413 | 0.851 [0.837, 0.865] |",
     "| phishing_pot → Nazario | 0.896 | 0.396 | 0.549 | 0.846 [0.831, 0.862] |"),
    ("README.md",
     "| Nazario → phishing_pot | 0.690 | 0.159 | 0.259 | 0.649 [0.630, 0.667] |",
     "| Nazario → phishing_pot | 0.718 | 0.150 | 0.249 | 0.656 [0.637, 0.675] |"),
    ("README.md",
     "| phishing_pot → Nazario | 0.413 | 0.851 | 0.003 | **0.989** |",
     "| phishing_pot → Nazario | 0.549 | 0.846 | 0.003 | **0.989** |"),
    ("README.md",
     "| Nazario → phishing_pot | 0.259 | 0.649 | **0.652** | **0.999** |",
     "| Nazario → phishing_pot | 0.249 | 0.656 | **0.652** | **0.999** |"),
    ("README.md",
     "13.0% and 3.4% recall at 1% false positives",
     "17.4% and 4.4% recall at 1% false positives"),
    # The stat card, the chart's alt text and the "what it gets wrong" list, all of which
    # stated cross-corpus numbers no generator owned.
    ("docs/index.html", "13.0% / 3.4% recall at 1% FP",
     "17.4% / 4.4% recall at 1% FP"),
    ("docs/index.html",
     "ROC AUC as three points: 0.975 in corpus, 0.851 phishing_pot to Nazario, "
     "0.649 Nazario to phishing_pot",
     "ROC AUC as three points: 0.972 in corpus, 0.846 phishing_pot to Nazario, "
     "0.656 Nazario to phishing_pot"),
    ("docs/index.html",
     "Nazario &rarr; phishing_pot is AUC 0.700: the ranking survives less than "
     "half as well, and the cutoff fitted on the other corpus does not travel at all.",
     "Nazario &rarr; phishing_pot is AUC 0.656: the ranking survives less than "
     "half as well, and the cutoff fitted on the other corpus does not travel at all."),
    # The cross-corpus row, which was hand-typed and stale by four numbers.
    ("docs/index.html",
     "phishing_pot &rarr; Nazario: AUC 0.851 [0.837, 0.865], <b>13.0%</b> recall at 1% FP; "
     "Nazario &rarr; phishing_pot: AUC <b>0.649</b> [0.630, 0.667], <b>3.4%</b> recall at 1% FP",
     "phishing_pot &rarr; Nazario: AUC 0.846 [0.831, 0.862], <b>17.4%</b> recall at 1% FP; "
     "Nazario &rarr; phishing_pot: AUC <b>0.656</b> [0.637, 0.675], <b>4.4%</b> recall at 1% FP"),
    # The fitted lines are the model's own numbers, not the integer cutoff the engine
    # compares against: a page that showed 47 for both would hide a threshold move.
    # The console's speed sentence, with placeholder numbers in the "before" text: the cell has to
    # match whatever is there and write the fixture's figures, which is the whole point of it.
    ("docs/console.html",
     "A scan costs about 9.9 ms plus 9.99 ms per KB of message in this tab, against about 9.9 ms "
     "plus 9.99 ms per KB for the same engine running natively",
     "A scan costs about 3.6 ms plus 0.16 ms per KB of message in this tab, against about 1.3 ms "
     "plus 0.08 ms per KB for the same engine running natively"),
    ("docs/console.html",
     "Of the wait before the first verdict, about 9.9 s is inside the Python runtime and about 999 "
     "ms is the engine's own imports compiling; neither goes away with a cache",
     "Of the wait before the first verdict, about 1.1 s is inside the Python runtime and about 379 "
     "ms is the engine's own imports compiling; neither goes away with a cache"),
    ("docs/METHOD.md", "Thresholds: malicious >= 50, suspicious >= 40.",
     "Thresholds: malicious >= 47.5, suspicious >= 37.5."),
]


class RendererFormatting(unittest.TestCase):
    def test_the_rendered_strings_are_exactly_what_the_page_needs(self):
        for path, before, expected in SAMPLES:
            rendered = apply_cells(before, path, FIXTURE, [])
            self.assertEqual(rendered, expected, "%s: %r" % (path, before))

    def test_every_cell_is_covered_by_the_fixture(self):
        used = set()
        for _path, _pattern, template in CELLS:
            for name in __import__("re").findall(r"\{(\w+)\}", template):
                used.add(name)
        missing = sorted(used - set(FIXTURE))
        self.assertEqual(missing, [], "the fixture does not exercise: %s" % missing)


class MissingFieldStopsTheRun(unittest.TestCase):
    def test_a_missing_field_names_itself_and_writes_nothing(self):
        with self.assertRaises(SystemExit) as caught:
            _field({"test_pooled": {"precision": 0.95}}, "test_pooled.ham_flagged", "metrics.json")
        message = str(caught.exception)
        self.assertIn("ham_flagged", message)
        self.assertIn("metrics.json", message)


if __name__ == "__main__":
    unittest.main()
