"""Which evidence codes may carry a negative weight, and what that costs.

The fit is free to give a code whose static points are positive a negative
coefficient, and several carry one: `high_risk_link` at -1.08, `iframe`,
`link_flood`, `reply_to_mismatch`. On a real phishing message that reads as "a
high-risk link reduced the score by 4.3", which is defensible as arithmetic and
indefensible to an analyst.

Two blunt fixes have already been measured and rejected: pinning every weight to
zero or above costs 17 points of dev recall (0.965 -> 0.763), and the narrow sign
lock that ships now only covers the codes that argue for innocence.

This measures a third shape - a floor that depends on the code, not on the model.
The rule: a code may keep a negative weight only if it fires at a comparable rate
in both phishing corpora. A code that is an order of magnitude more common in one
corpus than the other cannot carry a direction; it can only scale, because what
it has learned is which corpus a message came from. That is the same test that
caught `dmarc_pass`.

Four variants are fitted on dev and scored on test, all with the shipped
exclusions:

    sign_lock     the shipped model: negative-points codes pinned to >= 0
    corpus_floor  additionally, any code whose activation rate differs by
                  >= RATIO between the two phishing corpora is pinned to >= 0
    clamp_all     every weight pinned to >= 0 (the rejected blunt rule)
    unconstrained the model before any of this

    python3 scripts/measure_weight_floors.py
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from collections import Counter

import numpy as np

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from scripts.fit_weights import best_threshold, build_matrix, fit_logistic, metrics  # noqa: E402
from phishscope.scoring import LOGIT_SPAN, score_from_logit  # noqa: E402

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
RATIO = 5.0
MIN_RATE = 0.01


def load(path: str) -> list[dict]:
    rows = []
    with open(path, encoding="utf-8") as fh:
        for line in fh:
            row = json.loads(line)
            if row.get("verdict") != "error":
                rows.append(row)
    return rows


def rates(rows: list[dict], vocab: list[str]) -> dict:
    """Activation rate per code, for the two phishing corpora."""
    groups = {"pot": [r for r in rows if r["source"] == "phishing_pot"],
              "naz": [r for r in rows if r["source"].startswith("nazario")]}
    out = {}
    for code in vocab:
        out[code] = {
            name: (sum(1 for row in group if code in (row.get("features") or {})) / len(group)
                   if group else 0.0)
            for name, group in groups.items()
        }
    return out


def corpus_specific(code_rates: dict) -> bool:
    pot, naz = code_rates["pot"], code_rates["naz"]
    if max(pot, naz) < MIN_RATE:
        return False
    low = max(min(pot, naz), 1e-6)
    return max(pot, naz) / low >= RATIO


def fit_variant(dev, test, vocab, lock: np.ndarray) -> dict:
    X_dev = build_matrix(dev, vocab)
    y_dev = np.array([1.0 if r["label"] == "phishing" else 0.0 for r in dev])
    w = fit_logistic(X_dev, y_dev, l2=2.0, sign_lock=lock)
    dev_scores = np.array([score_from_logit(float(z)) for z in X_dev @ w])
    threshold, dev_result = best_threshold(dev_scores, y_dev)
    X_test = build_matrix(test, vocab)
    y_test = np.array([1.0 if r["label"] == "phishing" else 0.0 for r in test])
    test_scores = np.array([score_from_logit(float(z)) for z in X_test @ w])
    test_result = metrics(test_scores, y_test, threshold)
    return {
        "threshold": round(threshold, 1),
        "dev": {k: round(v, 4) if isinstance(v, float) else v for k, v in dev_result.items()},
        "test": {k: round(v, 4) if isinstance(v, float) else v for k, v in test_result.items()},
        "negative_weights": sorted(code for code, value in zip(vocab, w[:-1]) if value < 0),
    }


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--scores", default="eval/results/scores.jsonl")
    parser.add_argument("--out", default="eval/results/weight_floors.json")
    args = parser.parse_args()
    rows = load(os.path.join(ROOT, args.scores))
    dev = [r for r in rows if r.get("split") == "dev"]
    test = [r for r in rows if r.get("split") == "test"]

    counts: Counter = Counter()
    for row in dev:
        for code in (row.get("features") or {}):
            counts[code] += 1
    vocab = sorted(code for code, count in counts.items() if count >= 20 and code != "dmarc_pass")

    point_sign = {}
    for row in dev:
        for code, points in (row.get("features") or {}).items():
            if points:
                point_sign.setdefault(code, points > 0)

    innocence_lock = np.array([not point_sign.get(code, True) for code in vocab], dtype=bool)
    code_rates = rates(rows, vocab)
    corpus_lock = np.array([innocence_lock[i] or corpus_specific(code_rates[code])
                            for i, code in enumerate(vocab)], dtype=bool)
    clamp_lock = np.ones(len(vocab), dtype=bool)
    no_lock = np.zeros(len(vocab), dtype=bool)

    # iterative: a code whose fitted weight is negative is dropped from the model
    # rather than kept as a subtraction, and the fit repeats until no weight is
    # negative. The finding still reaches the analyst as evidence; it just carries
    # no coefficient.
    drop: set[str] = set()
    drop_history = []
    keep = list(vocab)
    for _ in range(6):
        keep = [code for code in vocab if code not in drop]
        X_dev = build_matrix(dev, keep)
        y_dev = np.array([1.0 if r["label"] == "phishing" else 0.0 for r in dev])
        w = fit_logistic(X_dev, y_dev, l2=2.0, sign_lock=None)
        negatives = [code for code, value in zip(keep, w[:-1]) if value < 0]
        if not negatives:
            break
        drop_history.append(sorted(negatives))
        drop.update(negatives)
    X_dev = build_matrix(dev, keep)
    y_dev = np.array([1.0 if r["label"] == "phishing" else 0.0 for r in dev])
    w = fit_logistic(X_dev, y_dev, l2=2.0, sign_lock=None)
    dev_scores = np.array([score_from_logit(float(z)) for z in X_dev @ w])
    threshold, dev_result = best_threshold(dev_scores, y_dev)
    X_test = build_matrix(test, keep)
    y_test = np.array([1.0 if r["label"] == "phishing" else 0.0 for r in test])
    test_scores = np.array([score_from_logit(float(z)) for z in X_test @ w])
    variants_drop = {
        "threshold": round(threshold, 1),
        "dev": {k: round(v, 4) if isinstance(v, float) else v for k, v in dev_result.items()},
        "test": {k: round(v, 4) if isinstance(v, float) else v for k, v in metrics(test_scores, y_test, threshold).items()},
        "negative_weights": [],
        "dropped": sorted(drop),
        "rounds": drop_history,
        "codes_in_model": len(keep),
    }
    print(f"{'drop_negatives':<14} dev F1 {variants_drop['dev']['f1']:.4f} "
          f"recall {variants_drop['dev']['recall']:.4f} | "
          f"test P {variants_drop['test']['precision']:.4f} R {variants_drop['test']['recall']:.4f} "
          f"F1 {variants_drop['test']['f1']:.4f} | dropped {len(drop)} codes")

    variants = {"drop_negatives": variants_drop}
    for name, lock in (
        ("sign_lock", innocence_lock),
        ("corpus_floor", corpus_lock),
        ("clamp_all", clamp_lock),
        ("unconstrained", no_lock),
    ):
        variants[name] = fit_variant(dev, test, vocab, lock)
        print(f"{name:<14} dev F1 {variants[name]['dev']['f1']:.4f} "
              f"recall {variants[name]['dev']['recall']:.4f} | "
              f"test P {variants[name]['test']['precision']:.4f} "
              f"R {variants[name]['test']['recall']:.4f} "
              f"F1 {variants[name]['test']['f1']:.4f} "
              f"| negative weights {len(variants[name]['negative_weights'])}")

    specific = sorted(code for code in vocab if corpus_specific(code_rates[code]))
    payload = {
        "scores": args.scores,
        "ratio": RATIO,
        "min_rate": MIN_RATE,
        "corpus_specific_codes": specific,
        "code_rates": {code: {k: round(v, 4) for k, v in code_rates[code].items()} for code in specific},
        "variants": variants,
        "note": "dev and test are the corpus's own split; the threshold is chosen on dev by F1, as fit_weights does.",
    }
    with open(os.path.join(ROOT, args.out), "w", encoding="utf-8") as fh:
        json.dump(payload, fh, indent=2, sort_keys=True)
        fh.write("\n")
    print("corpus-specific codes:", specific)
    print(f"wrote {args.out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
