"""Cross-corpus check: fit on one corpus, evaluate on another.

This is the guard against corpus artefacts. If the engine only works because
2002 ham looks nothing like 2026 phishing, a model fitted on one corpus will
collapse on the other. The script fits with the same procedure as
``scripts/fit_weights.py`` and prints both directions.

    python3 scripts/cross_corpus.py --scores eval/results/scores.jsonl
"""

from __future__ import annotations

import argparse
import json
import sys
import os

import numpy as np

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from scripts.fit_weights import best_threshold, build_matrix, fit_logistic, metrics, _auc


def load(path: str) -> list[dict]:
    from phishscope.evaluate import load_cache
    return [row for row in load_cache(path) if row.get("verdict") != "error"]


def bootstrap(test_scores: np.ndarray, y_test: np.ndarray, threshold: float,
              iterations: int = 2000, seed: int = 20261228) -> dict:
    """Resample the test set and report where the cross-corpus figures land.

    The page's argument is that the two directions fail differently: one keeps its
    ranking and loses its operating point, the other loses its ranking. That argument
    rests on two AUCs and two F1s from a few thousand messages, quoted as bare points,
    so a reader cannot tell whether 0.649 is a ranking failure or a small sample. The
    threshold is held at the one fitted on the training corpus and never retuned inside
    a resample: retuning would measure the best achievable cutoff, not this one.
    """
    from scripts.calibration import recall_at_fpr

    rng = np.random.default_rng(seed)
    n = len(y_test)
    aucs: list[float] = []
    f1s: list[float] = []
    recalls: list[float] = []
    for _ in range(iterations):
        index = rng.integers(0, n, n)
        scores, labels = test_scores[index], y_test[index]
        if labels.min() == labels.max():
            continue  # a resample with one class has no ranking to score
        aucs.append(float(_auc(scores, labels)))
        f1s.append(float(metrics(scores, labels, threshold)["f1"]))
        recalls.append(recall_at_fpr(scores, labels, 0.01))

    def interval(values: list[float]) -> list[float]:
        return [round(float(np.percentile(values, 2.5)), 4),
                round(float(np.percentile(values, 97.5)), 4)]

    return {
        "iterations": len(aucs),
        "seed": seed,
        "auc": interval(aucs),
        "f1": interval(f1s),
        "recall_at_fpr_1pct": interval(recalls),
    }


def fit_and_eval(train: list[dict], test: list[dict], exclude: set[str], l2: float = 2.0) -> dict:
    counts: dict[str, int] = {}
    for row in train:
        for code in (row.get("features") or {}):
            counts[code] = counts.get(code, 0) + 1
    vocab = sorted(code for code, count in counts.items() if count >= 20 and code not in exclude)
    X_train = build_matrix(train, vocab)
    y_train = np.array([1.0 if r["label"] == "phishing" else 0.0 for r in train])
    w = fit_logistic(X_train, y_train, l2=l2)
    from phishscope.scoring import score_from_logit
    train_scores = np.array([score_from_logit(float(z)) for z in X_train @ w])
    threshold, train_result = best_threshold(train_scores, y_train)

    X_test = build_matrix(test, vocab)
    y_test = np.array([1.0 if r["label"] == "phishing" else 0.0 for r in test])
    test_scores = np.array([score_from_logit(float(z)) for z in X_test @ w])
    test_result = metrics(test_scores, y_test, threshold)
    return {
        "train_rows": len(train), "test_rows": len(test),
        "threshold": round(threshold, 1),
        "train": {k: round(v, 4) if isinstance(v, float) else v for k, v in train_result.items()},
        "test": {k: round(v, 4) if isinstance(v, float) else v for k, v in test_result.items()},
        "test_auc": round(_auc(test_scores, y_test), 4),
        "bootstrap": bootstrap(test_scores, y_test, threshold),
    }


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--scores", default="eval/results/scores.jsonl")
    parser.add_argument("--out", default="eval/results/cross_corpus.json")
    args = parser.parse_args()

    rows = load(args.scores)
    exclude: set[str] = {"no_auth_headers", "spf_absent", "dkim_unsigned", "dmarc_none", "spf_none",
                         "html_only", "empty_body", "iframe", "link_flood", "subject_exclaim",
                         "many_link_domains", "null_return_path", "suspicious_vocabulary"}

    pot = [r for r in rows if r["source"] == "phishing_pot"]
    naz = [r for r in rows if r["source"].startswith("nazario")]
    ham = [r for r in rows if r["source"].startswith("spamassassin")]
    # only ham/spam negatives are usable for training
    pot_train = [r for r in pot if r["split"] == "dev"] + [r for r in ham if r["split"] == "dev"]
    pot_test = [r for r in pot if r["split"] == "test"] + [r for r in ham if r["split"] == "test"]
    naz_train = [r for r in naz if r["split"] == "dev"] + [r for r in ham if r["split"] == "dev"]
    naz_test = [r for r in naz if r["split"] == "test"] + [r for r in ham if r["split"] == "test"]

    results = {
        "pot_to_nazario": fit_and_eval(pot_train, naz_test, exclude),
        "nazario_to_pot": fit_and_eval(naz_train, pot_test, exclude),
    }
    with open(args.out, "w", encoding="utf-8") as fh:
        json.dump(results, fh, indent=2)
    for name, result in results.items():
        t = result["test"]
        print(f"{name}: train n={result['train_rows']} test n={result['test_rows']} "
              f"threshold={result['threshold']} P={t['precision']:.3f} R={t['recall']:.3f} "
              f"F1={t['f1']:.3f} AUC={result['test_auc']:.3f} "
              f"AUC 95% CI {result['bootstrap']['auc']} "
              f"F1 95% CI {result['bootstrap']['f1']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
