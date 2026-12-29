"""Score complete .eml files through the shipped engine, unchanged.

Superseded by ``scripts/slice_transfer.py``, which builds its own inputs (the
packed slice from the committed pack, the tail from a pinned upstream commit) and
records the sha256 of every message it scores. This script still works, but it
needs three directories built by hand, which is why the table it produced could
not be re-run; it is kept only for an ad-hoc comparison against a directory of
messages you already have.

This is a reproducibility check with one held-out slice attached. Both corpora
are sources this project already measures, so agreement with the published
figures is the expected result and not a finding; the held-out slice is the
part that can fail.

  packed slice    phishing_pot messages from the first 6,000 files in
                  repository order, the slice the committed corpus pack carries
  excluded slice  the files that 6,000-file cap left out, never scored before
  benign          933 messages from public Apache list archives, Nov-Dec 2026

Engine, weights and thresholds are untouched. The threshold used is the fitted
model threshold, which is what the tool ships and runs.

    python3 scripts/transfer_messages.py --packed-dir DIR --excluded-dir DIR \
        --ham-mbox FILE --out eval/results/transfer_messages.json
"""

from __future__ import annotations

import argparse
import json
import mailbox
import os
import statistics
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from phishscope.analyzer import analyze_bytes
from phishscope.scoring import VERDICT_MALICIOUS, VERDICT_SUSPICIOUS, load_model

MODEL = load_model()
THRESHOLDS = dict(MODEL.get("thresholds", {})) if MODEL else {}
MALICIOUS = float(THRESHOLDS.get("malicious", VERDICT_MALICIOUS))
SUSPICIOUS = float(THRESHOLDS.get("suspicious", VERDICT_SUSPICIOUS))


def score_eml_dir(path: str) -> list:
    rows = []
    for name in sorted(os.listdir(path)):
        if not name.endswith(".eml"):
            continue
        with open(os.path.join(path, name), "rb") as fh:
            raw = fh.read()
        try:
            analysis = analyze_bytes(raw, source=name)
        except Exception as exc:  # noqa: BLE001 - a crash is a result
            rows.append({"name": name, "error": type(exc).__name__})
            continue
        rows.append({"name": name, "score": analysis.score,
                     "codes": [f.code for f in analysis.findings if f.points > 0]})
    return rows


def score_mbox(path: str) -> list:
    rows = []
    for index, message in enumerate(mailbox.mbox(path)):
        try:
            analysis = analyze_bytes(message.as_bytes(), source="ham-%d" % index)
        except Exception as exc:  # noqa: BLE001
            rows.append({"name": index, "error": type(exc).__name__})
            continue
        rows.append({"name": index, "score": analysis.score,
                     "subject": (message.get("Subject") or "").strip()[:120],
                     "codes": [f.code for f in analysis.findings if f.points > 0]})
    return rows


def block(phishing: list, benign: list, threshold: float) -> dict:
    p = [r["score"] for r in phishing if "score" in r]
    b = [r["score"] for r in benign if "score" in r]
    flagged = sum(1 for s in p if s >= threshold)
    false_positives = sum(1 for s in b if s >= threshold)
    return {"phishing_n": len(p), "flagged": flagged, "missed": len(p) - flagged,
            "recall": round(flagged / len(p), 4) if p else None,
            "benign_n": len(b), "benign_flagged": false_positives,
            "benign_fpr": round(false_positives / len(b), 4) if b else None,
            "median_phishing_score": statistics.median(p) if p else None,
            "median_benign_score": statistics.median(b) if b else None}


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--packed-dir", required=True)
    parser.add_argument("--excluded-dir", required=True)
    parser.add_argument("--ham-mbox", required=True)
    parser.add_argument("--out", required=True)
    args = parser.parse_args()
    benign = score_mbox(args.ham_mbox)
    packed = score_eml_dir(args.packed_dir)
    excluded = score_eml_dir(args.excluded_dir)
    result = {
        "generated_by": "scripts/transfer_messages.py",
        "what_this_is": ("reproducibility check plus one held-out slice over complete .eml files with real "
                         "headers, scored by the shipped engine at its own threshold. Not a transfer: both corpora "
                         "are sources this project already measures, so agreement with the published figures is "
                         "expected and is not a finding."),
        "threshold": {"malicious": MALICIOUS, "suspicious": SUSPICIOUS,
                      "why": "the fitted model threshold, which is what the tool ships and runs; the module "
                             "constants of 70 and 40 apply only when no model loads"},
        "slices": {
            "packed_slice_reproduction": {
                "what": "first 6,000 files in repository order, the slice the committed corpus pack carries",
                "at_threshold": block(packed, benign, MALICIOUS),
                "at_70": block(packed, benign, 70.0),
                "published_comparison": {"per_source_recall_phishing_pot": 0.972}},
            "excluded_slice": {
                "what": ("the files the 6,000-file cap left out of the corpus pack; 8,182 exist now, 4,171 at "
                         "pack time, and none of them had been scored before this measurement"),
                "at_threshold": block(excluded, benign, MALICIOUS),
                "at_70": block(excluded, benign, 70.0),
                "caveat": "same source, different slice: this tests the slice, not the source"}},
        "benign_side": {
            "what": "933 messages from public Apache list archives, 26 Nov - 24 Dec 2026",
            "scope": "public mailing-list mail, not an enterprise inbox",
            "false_positives": [{"subject": r.get("subject", ""), "score": r["score"]}
                                 for r in benign if r.get("score", 0) >= MALICIOUS]},
        "corpora": {
            "phishing": {"source": "github.com/rf-peixoto/phishing_pot", "maintainer": "rf-peixoto",
                         "licence": "CC BY-NC 4.0, measurement only, not redistributed",
                         "already_a_source_of_this_project": True},
            "benign": {"source": "lists.apache.org mbox", "licence": "ASF Public Forum Archive Policy"}},
        "negative_result": ("no genuinely different public phishing corpus with full headers was found: the "
                            "alternatives are URL feeds without messages, agreement-gated corpora such as TREC "
                            "and IWSPA, or paid ones"),
    }
    with open(args.out, "w", encoding="utf-8") as fh:
        json.dump(result, fh, indent=2)
        fh.write("\n")
    for key in ("packed_slice_reproduction", "excluded_slice"):
        numbers = result["slices"][key]["at_threshold"]
        print("%s: recall %.4f over %d phishing, benign FPR %.4f over %d benign"
              % (key, numbers["recall"], numbers["phishing_n"], numbers["benign_fpr"], numbers["benign_n"]))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
