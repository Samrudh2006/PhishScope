"""Second-opinion baseline: TF-IDF + logistic regression on the same split.

This is not a shipping tool; it is the honest comparison point for the rule
engine. It sees only the message text (headers included as text), so it can
lean on vocabulary the engine never uses, which is exactly why it is worth
measuring.

    pip install scikit-learn
    python3 scripts/baseline_tfidf.py --scores eval/results/scores.jsonl

Writes eval/results/baseline_tfidf.json.
"""

from __future__ import annotations

import argparse
import json
import os
import struct
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))


def iter_pack(pack_path, index):
    with open(pack_path, "rb") as fh:
        for record in index:
            fh.seek(record["offset"])
            head = fh.read(4)
            if len(head) < 4:
                continue
            (length,) = struct.unpack("<I", head)
            yield record, fh.read(length)


def split_sets(texts, labels, splits, sources):
    def rows(pred, split):
        return [(t, y, s) for t, y, s, src in zip(texts, labels, splits, sources) if pred(src) and s == split]

    is_pot = lambda src: src == "phishing_pot"
    is_naz = lambda src: src.startswith("nazario")
    is_neg = lambda src: src.startswith("spamassassin")
    return {
        "pot_dev": rows(is_pot, "dev") + rows(is_neg, "dev"),
        "pot_test": rows(is_pot, "test") + rows(is_neg, "test"),
        "naz_dev": rows(is_naz, "dev") + rows(is_neg, "dev"),
        "naz_test": rows(is_naz, "test") + rows(is_neg, "test"),
    }


def _corpus_fingerprint(pack_dir: str) -> str:
    """A hash of the pack's own indexes, so a record says which corpus it was measured on."""
    import hashlib
    digest = hashlib.sha256()
    for name in sorted(os.listdir(pack_dir)):
        if name.endswith(".index.json"):
            with open(os.path.join(pack_dir, name), "rb") as fh:
                digest.update(fh.read())
    return digest.hexdigest()[:16]


def load_corpus(pack_dir: str) -> tuple[list[str], list[int], list[str], list[str]]:
    texts, labels, splits, sources = [], [], [], []
    summary = json.load(open(os.path.join(pack_dir, "summary.json")))
    for name, stats in summary.items():
        if stats.get("missing"):
            continue
        index = json.load(open(os.path.join(pack_dir, f"{name}.index.json")))
        for record, raw in iter_pack(os.path.join(pack_dir, f"{name}.pack"), index):
            texts.append(raw[:20000].decode("utf-8", "replace"))
            labels.append(1 if record["label"] == "phishing" else 0)
            splits.append(record["split"])
            sources.append(name)
    return texts, labels, splits, sources


def fit_predict(train, test, vectorizer_cls, model_cls):
    train_x = [t for t, _y, _s in train]
    train_y = [y for _t, y, _s in train]
    test_x = [t for t, _y, _s in test]
    test_y = [y for _t, y, _s in test]
    vectorizer = vectorizer_cls()
    model = model_cls()
    model.fit(vectorizer.fit_transform(train_x), train_y)
    scores = model.predict_proba(vectorizer.transform(test_x))[:, 1]
    return test_y, scores, len(vectorizer.vocabulary_)


def metrics_for(test_y, scores, threshold=0.5):
    from sklearn.metrics import precision_recall_fscore_support, roc_auc_score
    import numpy as np
    predictions = (np.asarray(scores) >= threshold).astype(int)
    precision, recall, f1, _ = precision_recall_fscore_support(test_y, predictions, average="binary", zero_division=0)
    return {"precision": round(float(precision), 4), "recall": round(float(recall), 4),
            "f1": round(float(f1), 4), "roc_auc": round(float(roc_auc_score(test_y, scores)), 4)}


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--pack", default="data/pack")
    parser.add_argument("--out", default="eval/results/baseline_tfidf.json")
    parser.add_argument("--mode", choices=["pooled", "cross"], default="pooled")
    args = parser.parse_args()

    from sklearn.feature_extraction.text import TfidfVectorizer
    from sklearn.linear_model import LogisticRegression
    from sklearn.metrics import precision_recall_fscore_support, roc_auc_score
    import sklearn

    texts, labels, splits, sources = load_corpus(args.pack)

    if args.mode == "cross":
        from sklearn.feature_extraction.text import TfidfVectorizer
        from sklearn.linear_model import LogisticRegression
        import sklearn

        sets = split_sets(texts, labels, splits, sources)
        def vec():
            return TfidfVectorizer(max_features=60000, ngram_range=(1, 2), min_df=3, sublinear_tf=True)
        def clf():
            return LogisticRegression(max_iter=2000, C=4.0, class_weight="balanced")

        results = {"tool": "tfidf-logreg-baseline", "sklearn_version": sklearn.__version__, "mode": "cross"}
        for name, train_key, test_key in (("pot_to_nazario", "pot_dev", "naz_test"),
                                          ("nazario_to_pot", "naz_dev", "pot_test")):
            train = sets[train_key]
            test = sets[test_key]
            test_y, scores, features = fit_predict(train, test, vec, clf)
            block = metrics_for(test_y, scores)
            block.update({"train_rows": len(train), "test_rows": len(test), "features": features})
            results[name] = block
            print(name, block)
        os.makedirs(os.path.dirname(args.out) or ".", exist_ok=True)
        json.dump(results, open(args.out, "w", encoding="utf-8"), indent=2)
        return 0
    train_x = [t for t, s in zip(texts, splits) if s == "dev"]
    train_y = [y for y, s in zip(labels, splits) if s == "dev"]
    test_x = [t for t, s in zip(texts, splits) if s == "test"]
    test_y = [y for y, s in zip(labels, splits) if s == "test"]

    vectorizer = TfidfVectorizer(max_features=60000, ngram_range=(1, 2), min_df=3, sublinear_tf=True)
    train_matrix = vectorizer.fit_transform(train_x)
    test_matrix = vectorizer.transform(test_x)
    model = LogisticRegression(max_iter=2000, C=4.0, class_weight="balanced")
    model.fit(train_matrix, train_y)
    scores = model.predict_proba(test_matrix)[:, 1]
    predictions = (scores >= 0.5).astype(int)
    precision, recall, f1, _ = precision_recall_fscore_support(test_y, predictions, average="binary")
    auc = roc_auc_score(test_y, scores)

    result = {
        "tool": "tfidf-logreg-baseline",
        "sklearn_version": sklearn.__version__,
        "train_rows": len(train_x),
        "test_rows": len(test_x),
        "threshold": 0.5,
        "precision": round(float(precision), 4),
        "recall": round(float(recall), 4),
        "f1": round(float(f1), 4),
        "roc_auc": round(float(auc), 4),
        "features": len(vectorizer.vocabulary_),
        # Which corpus this row describes. Without it a record outlives the split it was measured
        # on and nobody can tell: this file said 5,116 test rows against a corpus that has 5,112,
        # and the difference was invisible until the comparison table put the two denominators
        # side by side. A fingerprint makes that a failed comparison instead of a quiet one.
        "corpus_sha256": _corpus_fingerprint(args.pack),
    }
    os.makedirs(os.path.dirname(args.out) or ".", exist_ok=True)
    json.dump(result, open(args.out, "w", encoding="utf-8"), indent=2)
    print(json.dumps(result, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
