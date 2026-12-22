"""What does the text baseline actually exploit? Ablation and era probe.

The README has to explain why a bag of words reaches F1 0.999 on this corpus
while the rule engine reaches 0.95. This script answers it with measurements
rather than an opinion:

* fit the same TF-IDF + logistic regression on three views of the message -
  headers only, body only, and both - and see which view carries the result;
* score the modern_ham slice with the baseline whose negatives were 2002-2005
  ham, which is the era probe: if the baseline falls apart on 2024-2026
  legitimate mail, its edge is the corpus, not the model;
* list the tokens the baseline leans on hardest, so the claim can be checked.

Writes eval/results/baseline_ablation.json.

    python3 scripts/baseline_ablation.py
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


def split_message(raw: bytes) -> tuple[str, str]:
    head, _, body = raw[:20000].partition(b"\n\n")
    return head.decode("utf-8", "replace"), body.decode("utf-8", "replace")


def load(pack_dir: str):
    rows = []
    summary = json.load(open(os.path.join(pack_dir, "summary.json")))
    for name, stats in summary.items():
        if stats.get("missing"):
            continue
        index = json.load(open(os.path.join(pack_dir, f"{name}.index.json")))
        for record, raw in iter_pack(os.path.join(pack_dir, f"{name}.pack"), index):
            head, body = split_message(raw)
            rows.append({
                "id": record["id"],
                "source": name,
                "label": 1 if record["label"] == "phishing" else 0,
                "split": record["split"],
                "head": head,
                "body": body,
                "full": head + "\n\n" + body,
            })
    return rows


def fit_eval(train, test, key):
    from sklearn.feature_extraction.text import TfidfVectorizer
    from sklearn.linear_model import LogisticRegression
    from sklearn.metrics import roc_auc_score

    vectorizer = TfidfVectorizer(lowercase=True, ngram_range=(1, 2), min_df=3,
                                 sublinear_tf=True, max_features=200000)
    x_train = vectorizer.fit_transform([row[key] for row in train])
    x_test = vectorizer.transform([row[key] for row in test])
    model = LogisticRegression(max_iter=2000, C=1.0)
    model.fit(x_train, [row["label"] for row in train])
    proba = model.predict_proba(x_test)[:, 1]
    labels = [row["label"] for row in test]
    predicted = [1 if p >= 0.5 else 0 for p in proba]
    tp = sum(1 for y, p in zip(labels, predicted) if y == 1 and p == 1)
    fp = sum(1 for y, p in zip(labels, predicted) if y == 0 and p == 1)
    fn = sum(1 for y, p in zip(labels, predicted) if y == 1 and p == 0)
    precision = tp / (tp + fp) if tp + fp else 0.0
    recall = tp / (tp + fn) if tp + fn else 0.0
    f1 = 2 * precision * recall / (precision + recall) if precision + recall else 0.0
    auc = roc_auc_score(labels, proba) if len(set(labels)) > 1 else 0.0
    return {"precision": round(precision, 4), "recall": round(recall, 4),
            "f1": round(f1, 4), "roc_auc": round(auc, 4), "n": len(test)}


def top_tokens(train, key, limit=25):
    from sklearn.feature_extraction.text import TfidfVectorizer
    from sklearn.linear_model import LogisticRegression

    vectorizer = TfidfVectorizer(lowercase=True, ngram_range=(1, 2), min_df=3,
                                 sublinear_tf=True, max_features=200000)
    x = vectorizer.fit_transform([row[key] for row in train])
    model = LogisticRegression(max_iter=2000, C=1.0)
    model.fit(x, [row["label"] for row in train])
    names = vectorizer.get_feature_names_out()
    coefficients = model.coef_[0]
    order = coefficients.argsort()
    return ([str(names[i]) for i in order[::-1][:limit]],
            [str(names[i]) for i in order[:limit]])


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--pack", default="data/pack")
    parser.add_argument("--out", default="eval/results/baseline_ablation.json")
    parser.add_argument("--only", choices=("within", "cross", "both"), default="both")
    parser.add_argument("--direction", choices=("pot_to_nazario", "nazario_to_pot"), default=None)
    args = parser.parse_args()

    def save(payload: dict) -> None:
        os.makedirs(os.path.dirname(args.out) or ".", exist_ok=True)
        existing = {}
        if os.path.exists(args.out):
            with open(args.out, "r", encoding="utf-8") as fh:
                existing = json.load(fh)
        existing.update({k: v for k, v in payload.items() if v})
        with open(args.out, "w", encoding="utf-8") as fh:
            json.dump(existing, fh, indent=1, sort_keys=True)
            fh.write("\n")

    from sklearn.feature_extraction.text import TfidfVectorizer
    from sklearn.linear_model import LogisticRegression

    rows = load(args.pack)
    # The era probe trains without any modern mail at all: old ham/spam as the
    # negatives, old and new phishing as the positives. That is the setting in
    # which a bag of words looks perfect on this corpus.
    train = [row for row in rows if row["split"] == "dev" and row["source"] != "modern_ham"]
    test = [row for row in rows if row["split"] == "test" and row["source"] != "modern_ham"]
    modern = [row for row in rows if row["source"] == "modern_ham"]

    result = {"train_rows": len(train), "test_rows": len(test), "modern_rows": len(modern),
              "views": {}, "modern_ham_false_positive_rate": {}}
    for key in (("full", "head", "body") if args.only != "cross" else ()):
        vectorizer = TfidfVectorizer(lowercase=True, ngram_range=(1, 2), min_df=3,
                                     sublinear_tf=True, max_features=200000)
        x_train = vectorizer.fit_transform([row[key] for row in train])
        model = LogisticRegression(max_iter=1000, C=1.0)
        model.fit(x_train, [row["label"] for row in train])

        x_test = vectorizer.transform([row[key] for row in test])
        proba = model.predict_proba(x_test)[:, 1]
        labels = [row["label"] for row in test]
        predicted = [1 if p >= 0.5 else 0 for p in proba]
        tp = sum(1 for y, p in zip(labels, predicted) if y == 1 and p == 1)
        fp = sum(1 for y, p in zip(labels, predicted) if y == 0 and p == 1)
        fn = sum(1 for y, p in zip(labels, predicted) if y == 1 and p == 0)
        precision = tp / (tp + fp) if tp + fp else 0.0
        recall = tp / (tp + fn) if tp + fn else 0.0
        f1 = 2 * precision * recall / (precision + recall) if precision + recall else 0.0
        from sklearn.metrics import roc_auc_score
        auc = roc_auc_score(labels, proba)
        result["views"][key] = {"precision": round(precision, 4), "recall": round(recall, 4),
                                "f1": round(f1, 4), "roc_auc": round(auc, 4), "n": len(test)}

        x_modern = vectorizer.transform([row[key] for row in modern])
        modern_proba = model.predict_proba(x_modern)[:, 1]
        flagged = sum(1 for p in modern_proba if p >= 0.5)
        result["modern_ham_false_positive_rate"][key] = {
            "flagged": flagged, "n": len(modern), "rate": round(flagged / len(modern), 4)}
        print(key, result["views"][key], result["modern_ham_false_positive_rate"][key], flush=True)

        save({"views": result["views"], "modern_ham_false_positive_rate": result["modern_ham_false_positive_rate"],
              "train_rows": result["train_rows"], "test_rows": result["test_rows"],
              "modern_rows": result["modern_rows"]})
        if key == "full":
            names = vectorizer.get_feature_names_out()
            coefficients = model.coef_[0]
            order = coefficients.argsort()
            result["top_phishing_tokens"] = [str(names[i]) for i in order[::-1][:25]]
            result["top_ham_tokens"] = [str(names[i]) for i in order[:25]]

    # Cross-corpus: does the view that wins within the corpus also transfer?
    from sklearn.feature_extraction.text import TfidfVectorizer
    from sklearn.linear_model import LogisticRegression
    from sklearn.metrics import roc_auc_score

    def subset(pred, split):
        return [row for row in rows if pred(row["source"]) and row["split"] == split]

    is_pot = lambda name: name == "phishing_pot"
    is_naz = lambda name: name.startswith("nazario")
    is_neg = lambda name: name.startswith("spamassassin")
    directions = {
        "pot_to_nazario": (subset(is_pot, "dev") + subset(is_neg, "dev"),
                           subset(is_naz, "test") + subset(is_neg, "test")),
        "nazario_to_pot": (subset(is_naz, "dev") + subset(is_neg, "dev"),
                           subset(is_pot, "test") + subset(is_neg, "test")),
    }
    result["cross_corpus"] = {}
    for direction, (train_rows, test_rows) in directions.items():
        if args.only == "within":
            break
        if args.direction and direction != args.direction:
            continue
        result["cross_corpus"][direction] = {}
        for key in ("full", "head", "body"):
            vectorizer = TfidfVectorizer(lowercase=True, ngram_range=(1, 2), min_df=3,
                                         sublinear_tf=True, max_features=200000)
            x_train = vectorizer.fit_transform([row[key] for row in train_rows])
            model = LogisticRegression(max_iter=1000, C=1.0)
            model.fit(x_train, [row["label"] for row in train_rows])
            proba = model.predict_proba(vectorizer.transform([row[key] for row in test_rows]))[:, 1]
            labels = [row["label"] for row in test_rows]
            predicted = [1 if p >= 0.5 else 0 for p in proba]
            tp = sum(1 for y, p in zip(labels, predicted) if y == 1 and p == 1)
            fp = sum(1 for y, p in zip(labels, predicted) if y == 0 and p == 1)
            fn = sum(1 for y, p in zip(labels, predicted) if y == 1 and p == 0)
            precision = tp / (tp + fp) if tp + fp else 0.0
            recall = tp / (tp + fn) if tp + fn else 0.0
            f1 = 2 * precision * recall / (precision + recall) if precision + recall else 0.0
            result["cross_corpus"][direction][key] = {
                "precision": round(precision, 4), "recall": round(recall, 4),
                "f1": round(f1, 4), "roc_auc": round(roc_auc_score(labels, proba), 4)}
            print("cross", direction, key, result["cross_corpus"][direction][key], flush=True)
            save({"cross_corpus": result["cross_corpus"]})

    save(result)
    print("wrote", args.out)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
