#!/usr/bin/env python3
"""Publish every figure PhishScope stands behind as a file a reader can open at HEAD.

A figure used to be cited by the commit that produced it. A commit is provenance: it says
where a number came from, and it stops being a useful gate the moment a history is rewritten
or a clone is shallow, because then a correct number looks untraceable. This file is the gate
instead. Each figure names the file it lives in and the key inside it, so anyone - a person, a
hub page, a guard - can read the value at HEAD and compare.

    python3 scripts/render_figures.py            # write results/figures.json
    python3 scripts/render_figures.py --check    # fail when a value disagrees

Every figure here is derivable from a committed file, so there are no prose exceptions: the
numbers that are not are kept in docs/METHOD.md where the correction reads as a sentence, not
as a value in a list.

The schema is the one overmatch and kapala settled: {name, value, file, keys, note}.
"""

from __future__ import annotations

import json
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
OUT = os.path.join(ROOT, "results", "figures.json")

try:
    from phishscope.atomic_io import write_text
except ImportError:  # run from scripts/ with the package not yet on the path
    import os as _os, sys as _sys
    _sys.path.insert(0, _os.path.dirname(_os.path.dirname(_os.path.abspath(__file__))))
    from phishscope.atomic_io import write_text

# (name, file, key, kind, note[, hub_name]). The key is resolved inside the file; the kind
# decides how the value is written for a reader, and the same function formats both sides of
# the check, so a value cannot disagree with its file over rounding. hub_name is the label the
# hub page uses for the same figure, when it uses a different one: it is a mapping, not a
# second value, and a label the hub uses that this file does not carry is reported rather than
# invented.
FIGURES = [
    ("Held-out messages", "eval/results/metrics.json", "test_pooled.n", "int",
     "de-duplicated real messages, grouped so campaign variants cannot straddle the split",
     "Held-out test messages"),
    ("Precision", "eval/results/metrics.json", "test_pooled.precision", "rate3",
     "at the shipped cutoff of {cutoff}"),
    ("Recall", "eval/results/metrics.json", "test_pooled.recall", "rate3", "at the same cutoff"),
    ("F1", "eval/results/metrics.json", "test_pooled.f1", "rate3", "harmonic mean of the two above"),
    ("ROC AUC", "eval/results/metrics.json", "test_pooled.roc_auc", "rate3",
     "ranking quality, independent of the cutoff"),
    ("Ham flagged", "eval/results/metrics.json", "test_pooled.ham_false_positive_rate", "pct2",
     "false-positive rate over ham only, not over all non-phishing mail",
     "Ham false positive rate"),
    ("Held-out ham messages", "eval/results/metrics.json", "test_pooled.ham", "int",
     "the denominator the ham false-positive rate is taken over"),
    ("Ham flagged, count", "eval/results/metrics.json", "test_pooled.ham_flagged", "int",
     "ham messages flagged at the shipped cutoff, the numerator of the rate above; not the "
     "pooled false-positive count, which also carries spam"),
    ("Deployed cutoff", "eval/results/metrics.json", "test_pooled.threshold", "int",
     "the integer cutoff the shipped verdict uses; scores are integers and the engine compares "
     "against this, while the fitted lines above are the model's own numbers", "Deployed cutoff"),
    ("Tests", "eval/results/test_count.json", "count", "int", "collected by the build, run by CI"),
    ("Cross-corpus AUC, phishing_pot to Nazario", "eval/results/cross_corpus.json",
     "pot_to_nazario.test_auc", "rate3", "fit on one corpus, scored on the other"),
    ("Cross-corpus AUC, Nazario to phishing_pot", "eval/results/cross_corpus.json",
     "nazario_to_pot.test_auc", "rate3", "the direction that loses its ranking"),
    ("Analysis cost, median", "eval/results/engine_speed.json", "held_out.median_ms", "ms2",
     "one message on the held-out split, CPython"),
    ("Analysis cost, 95th percentile", "eval/results/engine_speed.json", "held_out.p95_ms", "ms2",
     "the tail a queue feels"),
    ("First analysis in a browser, cold", "eval/results/console_browser.json",
     "cold_load.analysis_ms", "ms0", "runtime fetch included, measured from one click"),
    ("Cost per link", "eval/results/url_cost.json", "ms_per_link_median", "ms3",
     "CPython, flat across 100 to 10,000 links"),
    ("Messages that changed band when the verdict rule changed", "eval/results/ceiling_change.json",
     "changed", "int", "of the held-out split, same weights, only scoring.py differs"),
    ("Phishing messages now benign under that rule", "eval/results/ceiling_change.json",
     "phishing_now_benign", "int", "all carry no evidence arguing for risk; below the flag cutoff either way"),

    # Per-source recall, cited by name. eval/results/per_source.json is keyed by source, so a
    # figure points at one slice instead of at a position in a list built in corpus order.
    ("Recall, phishing_pot", "eval/results/per_source.json", "phishing_pot.recall", "rate3",
     "the largest phishing slice, 1,721 messages"),
    ("Recall, Nazario #0", "eval/results/per_source.json", "nazario_0.recall", "rate3", "91 messages"),
    ("Recall, Nazario #1", "eval/results/per_source.json", "nazario_1.recall", "rate3", "124 messages"),
    ("Recall, Nazario #2", "eval/results/per_source.json", "nazario_2.recall", "rate3", "457 messages"),
    ("Recall, Nazario #3", "eval/results/per_source.json", "nazario_3.recall", "rate3", "693 messages"),
    ("Recall, Nazario 2005", "eval/results/per_source.json", "nazario_2005.recall", "rate3",
     "8 messages; its 95% interval is 0.215 to 0.785, so it is reported and not argued from"),
    ("Ham flagged, easy_ham", "eval/results/per_source.json", "spamassassin_easy_ham.fp_rate", "pct2",
     "751 messages"),
    ("Ham flagged, easy_ham_2", "eval/results/per_source.json", "spamassassin_easy_ham_2.fp_rate",
     "pct2", "463 messages"),
    ("Ham flagged, hard_ham", "eval/results/per_source.json", "spamassassin_hard_ham.fp_rate", "pct2",
     "70 deliberately spam-like newsletters; 9 of 70, the weakest slice"),
    ("Ham flagged, modern_ham", "eval/results/per_source.json", "modern_ham.fp_rate", "pct2",
     "191 held-out 2024-2026 list messages"),

    # Campaign grouping, the two numbers the README's table quotes.
    ("Campaigns in the committed gate pack", "eval/results/campaigns.json", "gate_pack.campaigns",
     "int", "300 messages, 150 phishing and 150 ham"),
    ("Messages in a gate-pack wave of two or more", "eval/results/campaigns.json",
     "gate_pack.in_multi_message_campaigns", "int", "list threads group as waves, which is the cost side"),
    ("Campaigns in 6,000 phishing_pot messages", "eval/results/campaigns.json",
     "phishing_pot.campaigns", "int", "computed from each message's own evidence"),
    ("Messages in a phishing_pot wave of two or more", "eval/results/campaigns.json",
     "phishing_pot.in_multi_message_campaigns", "int", "of 6,000"),

    # Cross-corpus F1, the two figures the README's comparison table quotes.
    ("Cross-corpus F1, phishing_pot to Nazario", "eval/results/cross_corpus.json",
     "pot_to_nazario.test.f1", "rate3", "the direction that keeps its ranking and loses its operating point"),
    ("Cross-corpus F1, Nazario to phishing_pot", "eval/results/cross_corpus.json",
     "nazario_to_pot.test.f1", "rate3", "the direction that loses its ranking"),
]


def resolve(document, key: str):
    node = document
    for part in key.split("."):
        node = node[int(part)] if isinstance(node, list) else node[part]
    return node


def formatted(value, kind: str) -> str:
    if kind == "int":
        return "{:,}".format(int(value))
    if kind == "rate3":
        return "%.3f" % float(value)
    if kind == "pct2":
        return "%.2f%%" % (100 * float(value))
    if kind == "ms0":
        return "{:,} ms".format(int(round(float(value))))
    if kind == "ms2":
        return "%.2f ms" % float(value)
    if kind == "ms3":
        return "%.3f ms" % float(value)
    raise SystemExit("unknown kind %r" % kind)


def build() -> dict:
    # A note that names a number beside the value is a claim about that value, and nothing
    # compared the two: the precision note read "at the shipped cutoff of 50" beside a value
    # computed at 51, and the hub reproduces a note verbatim, so the deployed page carried the
    # wrong cutoff while the metrics said otherwise. The cutoff now comes from the same file the
    # value does, so the two cannot disagree.
    with open(os.path.join(ROOT, "eval/results/metrics.json"), encoding="utf-8") as handle:
        cutoff = formatted(resolve(json.load(handle), "test_pooled.threshold"), "int")
    figures = []
    for entry in FIGURES:
        name, rel, key, kind, note = entry[:5]
        hub_name = entry[5] if len(entry) > 5 else None
        with open(os.path.join(ROOT, rel), encoding="utf-8") as handle:
            document = json.load(handle)
        computed = resolve(document, key)
        note = note.replace("{cutoff}", cutoff)
        if "{cutoff}" in note:
            raise SystemExit("a note placeholder was left unresolved: %r" % note)
        figure = {
            "name": name,
            "value": formatted(computed, kind),
            "file": rel,
            "keys": [key],
            "computed": computed,
            "note": note,
            "derivable": True,
        }
        if hub_name:
            figure["hub_name"] = hub_name
        figures.append(figure)
    # The engine version the figures were measured on, not the model's description string.
    sys.path.insert(0, ROOT)
    from phishscope.analyzer import __version__ as version
    return {
        "_comment": "Every figure this tool publishes, with the file it lives in and the key inside it. "
                    "A citation reads this file at HEAD; a commit is provenance, not the gate.",
        "tool": "phishscope",
        "version": version,
        "figures": figures,
    }


def check() -> int:
    if not os.path.exists(OUT):
        print("results/figures.json is missing (run python3 scripts/render_figures.py)", file=sys.stderr)
        return 1
    with open(OUT, encoding="utf-8") as handle:
        published = json.load(handle)
    wanted = build()
    problems = []
    by_name = {figure["name"]: figure for figure in published.get("figures", [])}
    for figure in wanted["figures"]:
        match = by_name.get(figure["name"])
        if not match:
            problems.append("%r is not published in results/figures.json" % figure["name"])
            continue
        if match["value"] != figure["value"]:
            problems.append("%r publishes %s; %s says %s"
                            % (figure["name"], match["value"], figure["file"], figure["value"]))
        # The unformatted value as well as the printed one: a file that carries the raw number
        # and drifts from it is a figure a reader can quote with more precision than the page,
        # and the check used to compare only the formatted string - found by asking this check
        # to reject a broken `computed`, which it accepted.
        if "computed" in match and match["computed"] != figure["computed"]:
            problems.append("%r records computed %r; %s says %r"
                            % (figure["name"], match["computed"], figure["file"],
                               figure["computed"]))
    for name in sorted(set(by_name) - {figure["name"] for figure in wanted["figures"]}):
        problems.append("%r is published but nothing derives it any more" % name)
    if problems:
        for problem in problems:
            print("figures: " + problem, file=sys.stderr)
        return 1
    print("figures: %d published, every value matches its file at HEAD" % len(published["figures"]))
    return 0


def main() -> int:
    if "--check" in sys.argv[1:]:
        return check()
    os.makedirs(os.path.dirname(OUT), exist_ok=True)
    write_text(OUT, json.dumps(build(), indent=1) + "\n")
    print("wrote results/figures.json (%d figures)" % len(FIGURES))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
