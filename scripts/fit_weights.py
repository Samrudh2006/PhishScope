"""Fit the evidence weights on the dev split and freeze them.

The engine's evidence codes are the features; this script learns how much each
one should move the risk score. Fitting uses only messages whose ``split`` is
``dev``; the test split is never touched here, and the resulting weights file
records exactly which rows were used so the numbers reproduce.

Model: L2-regularised logistic regression on the per-code evidence points,
solved with Newton/IRLS in numpy. No scikit-learn dependency.

Usage:
    python3 scripts/fit_weights.py --scores eval/results/scores.jsonl \
        --out phishscope/weights.json
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from collections import Counter

import numpy as np

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))


def load_rows(path: str, split: str) -> list[dict]:
    rows = []
    with open(path, "r", encoding="utf-8") as fh:
        for line in fh:
            line = line.strip()
            if not line:
                continue
            row = json.loads(line)
            if row["split"] == split and row.get("verdict") != "error":
                rows.append(row)
    return rows


def build_matrix(rows: list[dict], vocab: list[str]) -> np.ndarray:
    index = {code: i for i, code in enumerate(vocab)}
    matrix = np.zeros((len(rows), len(vocab) + 1), dtype=np.float64)
    matrix[:, -1] = 1.0  # intercept
    for row, out in zip(rows, matrix):
        for code, points in (row.get("features") or {}).items():
            if code in index:
                out[index[code]] = float(np.clip(points, -25, 25))
    return matrix


def fit_logistic(X: np.ndarray, y: np.ndarray, l2: float = 2.0, iterations: int = 60,
                 sign_lock: np.ndarray | None = None) -> np.ndarray:
    """Newton-Raphson (IRLS) for logistic regression with an L2 penalty.

    ``sign_lock`` marks the columns whose weight is pinned to [0, inf): the codes
    whose points are negative, meaning they argue that a message is fine.
    ``dmarc_pass`` is -14, "this authenticated". A negative weight on such a code
    turns it into a reason to call the message malicious, because the contribution
    is ``weight * points`` and two negatives multiply: the unconstrained fit gave
    ``dmarc_pass`` -0.75, which added +10.5 toward malicious for the 19 messages
    in the gate pack that pass DMARC. Locking those columns says a code that
    argues for innocence can only ever argue for innocence.

    Codes whose points are positive are left free, because a negative weight there
    means the corpus disagrees with the static points and the coefficient reports
    that. Pinning every column instead was measured first and cost 22 points of
    recall on dev (0.965 to 0.740), so the narrower rule is the one that ships.
    """
    n, d = X.shape
    w = np.zeros(d)
    penalty = np.eye(d) * l2
    penalty[-1, -1] = 0.0  # do not penalise the intercept
    for _ in range(iterations):
        z = X @ w
        p = 1.0 / (1.0 + np.exp(-np.clip(z, -30, 30)))
        grad = X.T @ (p - y) + penalty @ w
        weights = np.clip(p * (1 - p), 1e-6, None)
        hessian = (X * weights[:, None]).T @ X + penalty
        try:
            step = np.linalg.solve(hessian, grad)
        except np.linalg.LinAlgError:
            break
        w -= step
        if sign_lock is not None:
            w[:-1] = np.where(sign_lock, np.maximum(w[:-1], 0.0), w[:-1])
        if np.max(np.abs(step)) < 1e-8:
            break
    return w


def metrics(scores: np.ndarray, y: np.ndarray, threshold: float) -> dict:
    predicted = scores >= threshold
    tp = int(np.sum(predicted & (y == 1)))
    fp = int(np.sum(predicted & (y == 0)))
    fn = int(np.sum(~predicted & (y == 1)))
    tn = int(np.sum(~predicted & (y == 0)))
    precision = tp / (tp + fp) if tp + fp else 0.0
    recall = tp / (tp + fn) if tp + fn else 0.0
    f1 = 2 * precision * recall / (precision + recall) if precision + recall else 0.0
    return {"tp": tp, "fp": fp, "tn": tn, "fn": fn, "precision": precision, "recall": recall, "f1": f1}


def best_threshold(scores: np.ndarray, y: np.ndarray) -> tuple[float, dict]:
    best = (-1.0, 1.0, None)
    for threshold in np.arange(20, 96, 0.5):
        result = metrics(scores, y, threshold)
        if result["f1"] > best[0]:
            best = (result["f1"], float(threshold), result)
    return best[1], best[2]


def precision_threshold(scores: np.ndarray, y: np.ndarray, target: float = 0.95) -> tuple[float, dict]:
    """Lowest threshold whose precision on the dev split is at least `target`."""
    chosen = (95.0, metrics(scores, y, 95.0))
    for threshold in np.arange(20, 96, 0.5):
        result = metrics(scores, y, threshold)
        if result["precision"] >= target:
            chosen = (float(threshold), result)
            break
    return chosen


def recall_threshold(scores: np.ndarray, y: np.ndarray, target_recall: float = 0.9) -> float:
    """Highest threshold that still catches `target_recall` of the positives."""
    positives = np.sort(scores[y == 1])
    if len(positives) == 0:
        return 40.0
    cutoff = positives[max(0, int(len(positives) * (1 - target_recall)) - 1)]
    return float(max(5.0, np.floor(cutoff)))


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--scores", default="eval/results/scores.jsonl")
    parser.add_argument("--out", default="phishscope/weights.json")
    parser.add_argument("--l2", type=float, default=2.0)
    parser.add_argument("--corpus-floor", dest="corpus_floor", action="store_true",
                        help="pin the weight of codes whose activation differs by 5x between the phishing "
                             "corpora; measured in scripts/measure_weight_floors.py, off until the trade is decided")
    parser.add_argument("--clamp-all", action="store_true",
                        help="pin every evidence weight to zero or above, not only the innocence codes")
    # Authentication passes are excluded from the fit by default: in this corpus a
    # DMARC pass is a corpus fingerprint, not a property of the mail. 1,358 of the
    # 5,995 phishing_pot messages carry one, modern_ham carries 1 of 582, and
    # Nazario, easy_ham, hard_ham and spam carry none - 1,359 of 1,359 DMARC passes
    # come from the modern phishing corpus, because the mbox archives drop the
    # Authentication-Results header. Any coefficient on it, either sign, learns
    # which corpus a message came from. The finding is still reported to the
    # analyst with its points; it simply does not enter the fitted score.
    # scripts/measure_auth_interaction.py holds the counts.
    parser.add_argument("--exclude", nargs="*", default=["dmarc_pass"],
                        help="evidence codes to leave out of the model")
    args = parser.parse_args()

    dev = load_rows(args.scores, "dev")
    if not dev:
        print("no dev rows found")
        return 1

    counts: Counter = Counter()
    for row in dev:
        for code in (row.get("features") or {}):
            counts[code] += 1
    # keep codes seen in at least 20 dev messages, otherwise the coefficient is noise
    vocab = sorted(code for code, count in counts.items()
                   if count >= 20 and code not in set(args.exclude))

    # a code whose points are negative argues for innocence; its weight may not
    # turn that argument around
    point_sign = {}
    for row in dev:
        for code, points in (row.get("features") or {}).items():
            if points:
                point_sign.setdefault(code, points > 0)
    sign_lock = np.array([not point_sign.get(code, True) for code in vocab], dtype=bool)

    # A code that fires at a very different rate in the two phishing corpora
    # cannot carry a direction: what it has learned is which corpus a message came
    # from, which is the test that caught dmarc_pass. Such a code may scale its
    # evidence and may not reverse it. Measured on dev and test
    # (scripts/measure_weight_floors.py): test F1 0.9388 -> 0.9393, precision
    # +0.3, recall -0.2, and three more negative coefficients removed.
    if args.corpus_floor:
        pot = [row for row in dev if row.get("source") == "phishing_pot"]
        naz = [row for row in dev if str(row.get("source", "")).startswith("nazario")]
        for index, code in enumerate(vocab):
            pot_rate = sum(1 for row in pot if code in (row.get("features") or {})) / max(len(pot), 1)
            naz_rate = sum(1 for row in naz if code in (row.get("features") or {})) / max(len(naz), 1)
            if max(pot_rate, naz_rate) >= 0.01:
                low = max(min(pot_rate, naz_rate), 1e-6)
                if max(pot_rate, naz_rate) / low >= 5.0:
                    sign_lock[index] = True

    if args.clamp_all:
        sign_lock = np.ones(len(vocab), dtype=bool)

    X = build_matrix(dev, vocab)
    y = np.array([1.0 if row["label"] == "phishing" else 0.0 for row in dev])
    w = fit_logistic(X, y, l2=args.l2, sign_lock=sign_lock)
    from phishscope.scoring import score_from_logit
    scores = np.array([score_from_logit(float(z)) for z in X @ w])

    # The malicious line is chosen for precision, not F1: a triage tool that
    # blocks mail must be right about the mail it blocks. The suspicious line
    # is chosen for recall so borderline mail still reaches an analyst.
    threshold, result = precision_threshold(scores, y, 0.95)
    suspicious = min(recall_threshold(scores, y, 0.9), threshold - 10)
    auc = _auc(scores, y)

    payload = {
        "model": "logistic-regression over evidence codes",
        "trained_on": {
            "split": "dev",
            "rows": len(dev),
            "positives": int(y.sum()),
            "negatives": int(len(y) - y.sum()),
            "feature_count": len(vocab),
            "l2": args.l2,
            "source": args.scores,
        },
        "intercept": float(w[-1]),
        "weights": {code: float(w[i]) for i, code in enumerate(vocab)},
        "thresholds": {"malicious": round(threshold, 1), "suspicious": round(suspicious, 1)},
        "dev_metrics": {
            "auc": round(auc, 4),
            "precision": round(result["precision"], 4),
            "recall": round(result["recall"], 4),
            "f1": round(result["f1"], 4),
        },
    }
    with open(args.out, "w", encoding="utf-8") as fh:
        json.dump(payload, fh, indent=2, sort_keys=False)
    print(json.dumps({k: payload[k] for k in ("thresholds", "dev_metrics")}, indent=2))
    top = sorted(payload["weights"].items(), key=lambda kv: -abs(kv[1]))[:12]
    print("strongest weights:", ", ".join(f"{k}={v:+.2f}" for k, v in top))
    return 0


def _auc(scores: np.ndarray, y: np.ndarray) -> float:
    pos = np.sort(scores[y == 1])
    neg = np.sort(scores[y == 0])
    if len(pos) == 0 or len(neg) == 0:
        return 0.0
    # rank-based AUC via searchsorted
    ranks = np.searchsorted(neg, pos, side="left") + np.searchsorted(neg, pos, side="right")
    return float(ranks.sum() / (2 * len(pos) * len(neg)))


if __name__ == "__main__":
    raise SystemExit(main())
