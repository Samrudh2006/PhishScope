"""Two questions about the cross-corpus result, measured separately.

1. Is the loss calibration or ranking?
   ``scripts/cross_corpus.py`` fits on one corpus and takes the F1-optimal
   threshold from *that* corpus, then applies the same score value to the
   other. If the score distributions differ between corpora, the operating
   point lands in the wrong place even when the ranking is fine. This script
   reports four operating points per direction:

   - ``train_f1``      the current behaviour: threshold chosen on the train
                       corpus, applied unchanged to the test corpus. Deployable.
   - ``quantile``      map the train threshold to its quantile in the train
                       scores and take the same quantile in the test scores.
                       Deployable for a batch, and it assumes the batch has a
                       similar positive rate.
   - ``fpr_match``     threshold on the test corpus that produces the same
                       false-positive rate the train threshold produced on the
                       train negatives. Oracle: it needs the test labels.
   - ``test_oracle``   F1-optimal threshold computed on the test corpus itself.
                       Oracle: the ceiling for any operating-point fix.

   Plus ``recall_at_fpr``: the best recall reachable at 1% and 5% false
   positives, which uses no threshold at all. If that is also low, no
   calibration can save it and the problem is ranking.

2. Which evidence codes carry corpus-specific weight?
   For every code the fitted model uses, this records its activation rate in
   each corpus and its contribution to the score gap between them, in score
   points (weight x rate difference x 100 / (2 * LOGIT_SPAN)). A code that is
   near 100% in one corpus's phishing and near 0% in the other's is an artefact
   of that corpus, not evidence about mail.

    python3 scripts/calibration.py
    python3 scripts/calibration.py --neutralise   # refit without the artefacts
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from collections import Counter

import numpy as np

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from scripts.cross_corpus import load
from scripts.fit_weights import best_threshold, build_matrix, fit_logistic, metrics, _auc
from phishscope.scoring import LOGIT_SPAN, score_from_logit

# codes the cross-corpus fit already leaves out: they are era artefacts by
# construction (they only mean something when the sender era is known)
ERA_EXCLUDE = {"no_auth_headers", "spf_absent", "dkim_unsigned", "dmarc_none", "spf_none",
               "html_only", "empty_body", "iframe", "link_flood", "subject_exclaim",
               "many_link_domains", "null_return_path", "suspicious_vocabulary"}

TO_POINTS = 100.0 / (2 * LOGIT_SPAN)


def fit(train: list[dict], exclude: set[str]) -> tuple[list[str], np.ndarray]:
    counts: Counter = Counter()
    for row in train:
        for code in (row.get("features") or {}):
            counts[code] += 1
    vocab = sorted(code for code, count in counts.items() if count >= 20 and code not in exclude)
    X = build_matrix(train, vocab)
    y = np.array([1.0 if r["label"] == "phishing" else 0.0 for r in train])
    return vocab, fit_logistic(X, y, l2=2.0)


def scores_for(rows: list[dict], vocab: list[str], w: np.ndarray) -> np.ndarray:
    X = build_matrix(rows, vocab)
    return np.array([score_from_logit(float(z)) for z in X @ w])


def labels(rows: list[dict]) -> np.ndarray:
    return np.array([1.0 if r["label"] == "phishing" else 0.0 for r in rows])


def recall_at_fpr(scores: np.ndarray, y: np.ndarray, fpr: float) -> float:
    neg = np.sort(scores[y == 0])
    if len(neg) == 0:
        return 0.0
    # lowest threshold whose false-positive rate is at most fpr
    allowed = int(np.floor(fpr * len(neg)))
    if allowed >= len(neg):
        return 1.0
    threshold = neg[len(neg) - allowed - 1] if allowed else neg[-1] + 1
    return float(np.mean(scores[y == 1] >= threshold))


def code_shift(train: list[dict], test: list[dict], vocab: list[str], w: np.ndarray) -> list[dict]:
    def rates(rows: list[dict], want: str) -> dict[str, float]:
        subset = [r for r in rows if r["label"] == want]
        if not subset:
            return {}
        return {code: sum(1 for r in subset if code in (r.get("features") or {})) / len(subset)
                for code in vocab}

    train_pos, train_neg = rates(train, "phishing"), rates(train, "not_phishing")
    test_pos, test_neg = rates(test, "phishing"), rates(test, "not_phishing")
    out = []
    for i, code in enumerate(vocab):
        weight = float(w[i])
        tp, tt = train_pos.get(code, 0.0), test_pos.get(code, 0.0)
        tn, te = train_neg.get(code, 0.0), test_neg.get(code, 0.0)
        out.append({
            "code": code,
            "weight": round(weight, 3),
            "train_phishing_rate": round(tp, 3),
            "test_phishing_rate": round(tt, 3),
            "train_ham_rate": round(tn, 3),
            "test_ham_rate": round(te, 3),
            # how much of the score gap between the corpora this code explains,
            # in score points on the 0-100 scale
            "shift_points": round(weight * (tt - tp) * TO_POINTS, 1),
            "flips_side": (tp - 0.5) * (tt - 0.5) < 0,
        })
    return sorted(out, key=lambda row: -abs(row["shift_points"]))


def direction(name: str, train: list[dict], test: list[dict], exclude: set[str]) -> dict:
    vocab, w = fit(train, exclude)
    y_train, y_test = labels(train), labels(test)
    train_scores = scores_for(train, vocab, w)
    test_scores = scores_for(test, vocab, w)

    train_threshold, _ = best_threshold(train_scores, y_train)
    current = metrics(test_scores, y_test, train_threshold)

    # quantile transfer: where does the train threshold sit in the train
    # distribution, and what score sits there in the test distribution?
    quantile = float(np.mean(train_scores < train_threshold))
    test_at_quantile = float(np.quantile(test_scores, quantile))
    quantile_result = metrics(test_scores, y_test, test_at_quantile)

    # fpr-matched (oracle): the false-positive rate the train threshold buys
    train_fpr = float(np.mean(train_scores[y_train == 0] >= train_threshold))
    neg_test = np.sort(test_scores[y_test == 0])
    allowed = int(np.floor(train_fpr * len(neg_test)))
    fpr_threshold = float(neg_test[len(neg_test) - allowed - 1]) if allowed else float(neg_test[-1] + 1)
    fpr_result = metrics(test_scores, y_test, fpr_threshold)

    # a threshold picked from the train corpus's *negatives* at a fixed
    # false-positive rate, which is deployable (no test labels) and is the
    # operating point the product actually cares about
    train_neg_sorted = np.sort(train_scores[y_train == 0])
    target_allowed = int(np.floor(0.01 * len(train_neg_sorted)))
    fpr_target_threshold = float(train_neg_sorted[len(train_neg_sorted) - target_allowed - 1]) \
        if target_allowed else float(train_neg_sorted[-1] + 1)
    fpr_target_result = metrics(test_scores, y_test, fpr_target_threshold)

    oracle_threshold, oracle_result = best_threshold(test_scores, y_test)

    return {
        "train_rows": len(train),
        "test_rows": len(test),
        "train_threshold": round(train_threshold, 1),
        "train_fpr": round(train_fpr, 4),
        "score_median_train": float(np.median(train_scores)),
        "score_median_test": float(np.median(test_scores)),
        "auc": round(_auc(test_scores, y_test), 4),
        "recall_at_fpr_1pct": round(recall_at_fpr(test_scores, y_test, 0.01), 4),
        "recall_at_fpr_5pct": round(recall_at_fpr(test_scores, y_test, 0.05), 4),
        "operating_points": {
            "train_f1": {"threshold": round(train_threshold, 1), **_round(current)},
            "quantile": {"threshold": round(test_at_quantile, 1), "quantile": round(quantile, 3),
                         **_round(quantile_result)},
            "fpr_target_1pct": {"threshold": round(fpr_target_threshold, 1),
                                **_round(fpr_target_result)},
            "fpr_match_oracle": {"threshold": round(fpr_threshold, 1), **_round(fpr_result)},
            "test_oracle": {"threshold": round(oracle_threshold, 1), **_round(oracle_result)},
        },
        "codes": code_shift(train, test, vocab, w),
    }


def _round(result: dict) -> dict:
    return {k: (round(v, 4) if isinstance(v, float) else v) for k, v in result.items()}


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--scores", default="eval/results/scores.jsonl")
    parser.add_argument("--out", default="eval/results/calibration.json")
    parser.add_argument("--neutralise", action="store_true",
                        help="also refit with codes that flip sides between corpora left out")
    args = parser.parse_args()

    rows = load(args.scores)
    pot = [r for r in rows if r["source"] == "phishing_pot"]
    naz = [r for r in rows if r["source"].startswith("nazario")]
    ham = [r for r in rows if r["source"].startswith("spamassassin")]
    pot_train = [r for r in pot if r["split"] == "dev"] + [r for r in ham if r["split"] == "dev"]
    pot_test = [r for r in pot if r["split"] == "test"] + [r for r in ham if r["split"] == "test"]
    naz_train = [r for r in naz if r["split"] == "dev"] + [r for r in ham if r["split"] == "dev"]
    naz_test = [r for r in naz if r["split"] == "test"] + [r for r in ham if r["split"] == "test"]

    result: dict = {"task": "is the cross-corpus loss calibration or ranking, and which codes carry it"}
    result["pot_to_nazario"] = direction("pot_to_nazario", pot_train, naz_test, ERA_EXCLUDE)
    result["nazario_to_pot"] = direction("nazario_to_pot", naz_train, pot_test, ERA_EXCLUDE)

    if args.neutralise:
        # codes that sit on opposite sides of 50% activation in the two corpora
        flipping: set[str] = set()
        for key in ("pot_to_nazario", "nazario_to_pot"):
            for code in result[key]["codes"]:
                if code["flips_side"] and abs(code["shift_points"]) >= 1.0:
                    flipping.add(code["code"])
        result["neutralised"] = {"excluded": sorted(flipping)}
        result["neutralised"]["pot_to_nazario"] = direction(
            "pot_to_nazario", pot_train, naz_test, ERA_EXCLUDE | flipping)
        result["neutralised"]["nazario_to_pot"] = direction(
            "nazario_to_pot", naz_train, pot_test, ERA_EXCLUDE | flipping)

    with open(args.out, "w", encoding="utf-8") as fh:
        json.dump(result, fh, indent=1, sort_keys=True)
        fh.write("\n")

    for key in ("pot_to_nazario", "nazario_to_pot"):
        block = result[key]
        print(f"{key}: auc {block['auc']} recall@fpr1% {block['recall_at_fpr_1pct']} "
              f"recall@fpr5% {block['recall_at_fpr_5pct']} "
              f"median train {block['score_median_train']} test {block['score_median_test']}")
        for name, point in block["operating_points"].items():
            print(f"   {name:<18} thr {point['threshold']:>5}  "
                  f"P {point['precision']:.3f} R {point['recall']:.3f} F1 {point['f1']:.3f}")
        print("   top shift codes:",
              ", ".join(f"{c['code']}{c['shift_points']:+.1f}" for c in block["codes"][:5]))
    if args.neutralise:
        print("neutralised by dropping:", ", ".join(result["neutralised"]["excluded"]))
        for key in ("pot_to_nazario", "nazario_to_pot"):
            point = result["neutralised"][key]["operating_points"]["train_f1"]
            print(f"   {key}: P {point['precision']:.3f} R {point['recall']:.3f} F1 {point['f1']:.3f}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
