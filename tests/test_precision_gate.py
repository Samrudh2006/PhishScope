"""Precision gate.

Scores the committed held-out pack and fails if precision or the ham
false-positive rate drops below the numbers in tests/gate.json. Those numbers
come from eval/results/metrics.json; raise them only with a new measurement.
"""

from __future__ import annotations

import gzip
import json
import os

from phishscope.analyzer import analyze_bytes

HERE = os.path.dirname(os.path.abspath(__file__))
GATE = json.load(open(os.path.join(HERE, "gate.json")))
PACK = os.path.join(HERE, "fixtures", "gate_pack.jsonl.gz")


def _score_pack():
    rows = []
    with gzip.open(PACK, "rb") as fh:
        for line in fh:
            item = json.loads(line)
            analysis = analyze_bytes(item["raw"].encode("utf-8", "replace"), source="gate")
            rows.append((item["label"], analysis.score))
    return rows


def test_precision_gate():
    rows = _score_pack()
    threshold = GATE["threshold"]
    tp = sum(1 for label, score in rows if label == "phishing" and score >= threshold)
    fp = sum(1 for label, score in rows if label != "phishing" and score >= threshold)
    fn = sum(1 for label, score in rows if label == "phishing" and score < threshold)
    precision = tp / (tp + fp) if tp + fp else 0.0
    recall = tp / (tp + fn) if tp + fn else 0.0
    assert round(precision, 3) >= GATE["precision"], f"precision {precision:.3f} fell below {GATE['precision']}"
    assert round(recall, 3) >= GATE["recall"], f"recall {recall:.3f} fell below {GATE['recall']}"


def test_ham_false_positive_gate():
    rows = _score_pack()
    threshold = GATE["threshold"]
    ham = [score for label, score in rows if label == "ham"]
    fp_rate = sum(1 for score in ham if score >= threshold) / len(ham)
    assert round(fp_rate, 4) <= GATE["ham_false_positive_rate"], (
        f"ham false-positive rate {fp_rate:.3f} exceeded {GATE['ham_false_positive_rate']}")
