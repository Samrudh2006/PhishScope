"""Can advance-fee fraud be separated from legitimate mail by this tool's evidence?

docs/EXTERNAL.md reports that 54.4% of the 3,332-message 419 corpus reaches the
engine's own malicious line and 80.0% sits at or above the suspicious line. The
open question was whether the language evidence separates that fraud from
legitimate mail better than the score does. This measures it.

The tool already computes the language codes that describe 419 mail -
``reward_language``, ``urgency_language``, ``generic_greeting``, ``subject_caps``
- it just does not let them add up to a verdict. So the measurement is: how many
of those four does a message need before the rule is worth anything, and does the
answer hold on mail that did not choose the rule?

Fit on one half of each set, test on the other half, and then test on a third set
that took no part in choosing anything: 250 real 2024-2026 Apache list messages
from ``scripts/fetch_modern_ham.py``.

    curl -sL -o /tmp/ceas.csv  https://raw.githubusercontent.com/rokibulroni/Phishing-Email-Dataset/HEAD/CEAS_08.csv
    curl -sL -o /tmp/ng.csv    https://raw.githubusercontent.com/rokibulroni/Phishing-Email-Dataset/HEAD/Nigerian_Fraud.csv
    python3 scripts/fetch_modern_ham.py --out /tmp/ps-modern-ham \
        --manifest /tmp/ps-modern-manifest.json --progress /tmp/ps-modern-progress.json \
        --total-cap 250
    python3 scripts/measure_fraud_separation.py --ceas /tmp/ceas.csv --nigerian /tmp/ng.csv \
        --modern /tmp/ps-modern-ham --out eval/results/fraud_separation.json
"""

from __future__ import annotations

import argparse
import csv
import glob
import json
import os
import random
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from phishscope.analyzer import analyze_bytes
from phishscope.scoring import load_model
from scripts.external_messages import build_message, read_rows

# The engine's own thresholds, not the module constants: weights.json ships a
# half-point malicious line, and a verdict measured at 70 is not one the tool ever
# gives.
_MODEL = load_model()
MALICIOUS = float((_MODEL or {}).get("thresholds", {}).get("malicious", 70))

csv.field_size_limit(1 << 30)

CODES = {"reward_language", "urgency_language", "generic_greeting", "subject_caps"}
SEED = 20261224


def score_message(raw: bytes) -> dict:
    analysis = analyze_bytes(raw, source="<measurement>")
    codes = {f.code for f in analysis.findings if f.points > 0}
    return {
        "score": analysis.score,
        "codes": sorted(codes),
        "language_codes": len(CODES & codes),
        "links": len(analysis.urls or []),
    }


def score_csv(path: str, label: str | None) -> list[dict]:
    rows = read_rows(path)
    if label is not None:
        rows = [r for r in rows if str(r.get("label")).strip() == label]
    out = []
    for row in rows:
        try:
            out.append(score_message(build_message(row)))
        except Exception:  # noqa: BLE001 - a message that will not parse is not a result
            continue
    return out


def score_dir(path: str) -> list[dict]:
    out = []
    for name in sorted(glob.glob(os.path.join(path, "*"))):
        if not os.path.isfile(name):
            continue
        try:
            out.append(score_message(open(name, "rb").read()))
        except Exception:  # noqa: BLE001
            continue
    return out


def rate(rows: list[dict], need: int) -> tuple[int, float]:
    hits = sum(1 for r in rows if r["language_codes"] >= need)
    return hits, (hits / len(rows) if rows else 0.0)


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--ceas", required=True)
    parser.add_argument("--nigerian", required=True)
    parser.add_argument("--modern", help="directory of modern ham .eml files")
    parser.add_argument("--out")
    args = parser.parse_args()

    fraud = score_csv(args.nigerian, None)
    ham = score_csv(args.ceas, "0")
    modern = score_dir(args.modern) if args.modern else []

    rng = random.Random(SEED)
    order = list(range(len(fraud)))
    rng.shuffle(order)
    half = len(order) // 2
    fraud_a = [fraud[i] for i in order[:half]]
    fraud_b = [fraud[i] for i in order[half:]]
    order = list(range(len(ham)))
    rng.shuffle(order)
    half = len(order) // 2
    ham_a = [ham[i] for i in order[:half]]
    ham_b = [ham[i] for i in order[half:]]

    table = []
    for need in (1, 2, 3):
        fa, ra_f = rate(fraud_a, need)
        ha, ra_h = rate(ham_a, need)
        fb, rb_f = rate(fraud_b, need)
        hb, rb_h = rate(ham_b, need)
        ma, ra_m = rate(modern, need)
        table.append({
            "need_of_4": need,
            "fit": {"fraud_hits": fa, "fraud_rate": round(ra_f, 4),
                    "ham_hits": ha, "ham_rate": round(ra_h, 4),
                    "precision": round(fa / (fa + ha), 3) if fa + ha else 0.0},
            "test": {"fraud_hits": fb, "fraud_rate": round(rb_f, 4),
                     "ham_hits": hb, "ham_rate": round(rb_h, 4),
                     "precision": round(fb / (fb + hb), 3) if fb + hb else 0.0},
            "modern": {"hits": ma, "messages": len(modern),
                       "rate": round(ra_m, 4) if modern else None},
        })

    payload = {
        "generated_by": "scripts/measure_fraud_separation.py",
        "seed": SEED,
        "codes": sorted(CODES),
        "messages": {"fraud": len(fraud), "ham": len(ham), "modern": len(modern)},
        "current_verdicts": {
            "threshold": MALICIOUS,
            "fraud_malicious": sum(1 for r in fraud if r["score"] >= MALICIOUS),
            "ham_malicious": sum(1 for r in ham if r["score"] >= MALICIOUS),
            "modern_malicious": sum(1 for r in modern if r["score"] >= MALICIOUS),
            "precision": round(
                sum(1 for r in fraud if r["score"] >= MALICIOUS) /
                max(1, sum(1 for r in fraud if r["score"] >= MALICIOUS)
                    + sum(1 for r in ham if r["score"] >= MALICIOUS)), 3),
        },
        "rule": table,
    }
    print(json.dumps(payload, indent=1, sort_keys=True))
    if args.out:
        os.makedirs(os.path.dirname(args.out) or ".", exist_ok=True)
        with open(args.out, "w", encoding="utf-8") as fh:
            json.dump(payload, fh, indent=1, sort_keys=True)
            fh.write("\n")
        print("wrote", args.out)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
