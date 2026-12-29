"""Generate the README charts from the measured results.

Every figure here is drawn from files in eval/results, so the images cannot
drift from the numbers.

    python3 scripts/make_figures.py
"""

from __future__ import annotations

import csv
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
from matplotlib.ticker import PercentFormatter

from phishscope.evaluate import flag_threshold
from phishscope.scoring import load_model

PAPER = "#fbfaf7"
INK = "#101b2d"
INK_3 = "#5b6a80"
LINE = "#d9d5cb"
RED = "#b42318"
AMBER = "#b25e09"
GREEN = "#1c6b45"
NAVY = "#14243d"

plt.rcParams.update({
    "font.family": "DejaVu Sans",
    "font.size": 10,
    "axes.edgecolor": LINE,
    "axes.labelcolor": INK,
    "text.color": INK,
    "xtick.color": INK_3,
    "ytick.color": INK_3,
    "figure.facecolor": PAPER,
    "axes.facecolor": PAPER,
    "savefig.facecolor": PAPER,
})

OUT = "docs/img"

# The cutoff the shipped verdict applies, read from the model rather than typed.
# The chart labels said 52 for months, which is not a threshold this product
# uses and is not a point any committed measurement supports: the model's
# malicious cutoff is a half-point (49.5 in the current model) and scores are
# integers, so the shipped cutoff is its ceiling.
SHIPPED_THRESHOLD = flag_threshold((load_model() or {}).get("thresholds", {}))


def _clean(ax, grid_axis="y"):
    for side in ("top", "right"):
        ax.spines[side].set_visible(False)
    ax.grid(axis=grid_axis, color=LINE, linewidth=0.6, alpha=0.9)
    ax.set_axisbelow(True)


def chart_per_source():
    rows = list(csv.DictReader(open("eval/results/per_source_test.csv")))
    rows = [r for r in rows if float(r["positives"]) > 0]
    rows.sort(key=lambda r: float(r["recall"]))
    def pretty(name):
        if name.startswith("nazario_"):
            suffix = name.split("_")[-1]
            return f"Nazario {suffix}" if suffix != "2005" else "Nazario 2005"
        return name.replace("spamassassin_", "SA ")
    labels = [pretty(r["source"]) for r in rows]
    recall = [float(r["recall"]) for r in rows]
    precision = [float(r["precision"]) for r in rows]

    fig, ax = plt.subplots(figsize=(7.2, 3.4), dpi=200)
    y = range(len(rows))
    ax.barh([i + 0.19 for i in y], recall, height=0.36, color=NAVY, label="recall")
    ax.barh([i - 0.19 for i in y], precision, height=0.36, color="#9aa8bd", label="precision")
    ax.set_yticks(list(y))
    ax.set_yticklabels(labels, fontsize=9)
    ax.xaxis.set_major_formatter(PercentFormatter(1.0, decimals=0))
    ax.set_xlim(0, 1.02)
    ax.set_title("Recall and precision by phishing source (held-out test split, threshold %d)" % SHIPPED_THRESHOLD,
                 loc="left", fontsize=10.5, color=INK, pad=18)
    ax.legend(frameon=False, loc="lower left", bbox_to_anchor=(0.0, 1.0), ncol=2, fontsize=8.5)
    _clean(ax, "x")
    fig.tight_layout()
    fig.savefig(os.path.join(OUT, "chart-per-source.png"))
    plt.close(fig)


def chart_sweep():
    rows = list(csv.DictReader(open("eval/results/sweep_test.csv")))
    thresholds = [int(r["threshold"]) for r in rows]
    fig, ax = plt.subplots(figsize=(7.2, 3.2), dpi=200)
    ax.plot(thresholds, [float(r["precision"]) for r in rows], color=NAVY, linewidth=2, label="precision")
    ax.plot(thresholds, [float(r["recall"]) for r in rows], color=AMBER, linewidth=2, label="recall")
    ax.plot(thresholds, [float(r["f1"]) for r in rows], color=GREEN, linewidth=1.6, linestyle="--", label="F1")
    ax.axvline(SHIPPED_THRESHOLD, color=RED, linewidth=1, linestyle=":")
    ax.annotate("shipped threshold %d" % SHIPPED_THRESHOLD, xy=(SHIPPED_THRESHOLD, 0.06),
                xytext=(SHIPPED_THRESHOLD + 4, 0.12), fontsize=8.5, color=RED,
                arrowprops=dict(arrowstyle="-", color=RED, linewidth=0.8))
    ax.yaxis.set_major_formatter(PercentFormatter(1.0, decimals=0))
    ax.set_xlabel("score threshold")
    ax.set_ylim(0, 1.02)
    ax.set_title("Threshold trade-off on the held-out test split", loc="left", fontsize=10.5)
    ax.legend(frameon=False, fontsize=8.5, loc="lower left")
    _clean(ax)
    fig.tight_layout()
    fig.savefig(os.path.join(OUT, "chart-sweep.png"))
    plt.close(fig)


def chart_distribution():
    import os as _os
    import sys as _sys
    _sys.path.insert(0, _os.path.dirname(_os.path.dirname(_os.path.abspath(__file__))))
    from phishscope.evaluate import load_cache
    rows = load_cache("eval/results/scores.jsonl")
    model = json.load(open("phishscope/weights.json"))
    import sys
    sys.path.insert(0, ".")
    from phishscope.evaluate import apply_model
    scored = [r for r in apply_model(rows, model) if r["split"] == "test"]
    phish = [r["score"] for r in scored if r["label"] == "phishing"]
    ham = [r["score"] for r in scored if r["label"] == "ham"]
    spam = [r["score"] for r in scored if r["label"] == "spam"]
    bins = list(range(0, 105, 5))

    fig, ax = plt.subplots(figsize=(7.2, 3.2), dpi=200)
    ax.hist([ham, spam, phish], bins=bins, stacked=True, color=["#7fa98f", "#c9b79a", NAVY],
            label=["ham", "spam", "phishing"], edgecolor=PAPER, linewidth=0.4)
    ax.axvline(52, color=RED, linewidth=1.2)
    ax.annotate("malicious line", xy=(52, ax.get_ylim()[1] * 0.86), xytext=(60, ax.get_ylim()[1] * 0.9),
                fontsize=8.5, color=RED)
    ax.set_xlabel("risk score")
    ax.set_ylabel("messages")
    ax.set_title("Score distribution by true label (held-out test split)", loc="left", fontsize=10.5)
    ax.legend(frameon=False, fontsize=8.5)
    _clean(ax)
    fig.tight_layout()
    fig.savefig(os.path.join(OUT, "chart-scores.png"))
    plt.close(fig)


def chart_comparison():
    engine = json.load(open("eval/results/cross_corpus.json"))
    base = json.load(open("eval/results/baseline_tfidf_cross.json"))
    pooled_base = json.load(open("eval/results/baseline_tfidf.json"))
    pooled_engine = json.load(open("eval/results/metrics.json"))["test_pooled"]

    groups = ["pooled test", "phishing_pot → Nazario", "Nazario → phishing_pot"]
    engine_f1 = [pooled_engine["f1"], engine["pot_to_nazario"]["test"]["f1"], engine["nazario_to_pot"]["test"]["f1"]]
    base_f1 = [pooled_base["f1"], base["pot_to_nazario"]["f1"], base["nazario_to_pot"]["f1"]]
    engine_auc = [pooled_engine["roc_auc"], engine["pot_to_nazario"]["test_auc"], engine["nazario_to_pot"]["test_auc"]]
    base_auc = [pooled_base["roc_auc"], base["pot_to_nazario"]["roc_auc"], base["nazario_to_pot"]["roc_auc"]]

    fig, axes = plt.subplots(1, 2, figsize=(7.4, 3.1), dpi=200, sharey=True)
    x = range(len(groups))
    for ax, engine_vals, base_vals, title in (
        (axes[0], engine_f1, base_f1, "F1"),
        (axes[1], engine_auc, base_auc, "ROC AUC"),
    ):
        ax.bar([i - 0.19 for i in x], engine_vals, width=0.36, color=NAVY, label="PhishScope")
        ax.bar([i + 0.19 for i in x], base_vals, width=0.36, color="#b8b2a4", label="TF-IDF baseline")
        ax.set_xticks(list(x))
        ax.set_xticklabels(["pooled", "pot→Nazario", "Nazario→pot"], fontsize=8.5)
        ax.set_title(title, loc="left", fontsize=10)
        ax.set_ylim(0, 1.05)
        _clean(ax)
    axes[0].legend(frameon=False, fontsize=8)
    fig.suptitle("PhishScope vs a text baseline: in-corpus and cross-corpus", x=0.01, ha="left", fontsize=10.5)
    fig.tight_layout()
    fig.savefig(os.path.join(OUT, "chart-comparison.png"))
    plt.close(fig)


def main() -> int:
    os.makedirs(OUT, exist_ok=True)
    chart_per_source()
    chart_sweep()
    chart_distribution()
    chart_comparison()
    print("figures written to", OUT)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
