"""Measure the template-similarity family on the committed gate pack.

Bank and evaluation set are disjoint: the first half of the phishing messages
builds the bank, the second half plus every ham message is scored against it. No
threshold is tuned here - TEMPLATE_THRESHOLD is fixed in phishscope/dom.py - and
a sweep is reported next to it so the sensitivity the single number hides is
visible.
"""

from __future__ import annotations

import argparse
import gzip
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from phishscope import dom                      # noqa: E402
from phishscope.analyzer import analyze_bytes   # noqa: E402
from phishscope.eml import parse_email          # noqa: E402


def load_pack(path: str) -> list[dict]:
    opener = gzip.open if path.endswith(".gz") else open
    with opener(path, "rt", encoding="utf-8") as fh:
        return [json.loads(line) for line in fh if line.strip()]


def confusion(rows: list[tuple[bool, bool]]) -> dict:
    tp = sum(1 for truth, called in rows if truth and called)
    fp = sum(1 for truth, called in rows if not truth and called)
    fn = sum(1 for truth, called in rows if truth and not called)
    tn = sum(1 for truth, called in rows if not truth and not called)
    precision = tp / (tp + fp) if tp + fp else 0.0
    recall = tp / (tp + fn) if tp + fn else 0.0
    return {"tp": tp, "fp": fp, "fn": fn, "tn": tn,
            "precision": round(precision, 4), "recall": round(recall, 4)}


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--pack", default="tests/fixtures/gate_pack.jsonl.gz")
    parser.add_argument("--out", default="eval/results/dom_templates.json")
    args = parser.parse_args()

    rows = load_pack(args.pack)
    phish = [row for row in rows if row["label"] == "phishing"]
    ham = [row for row in rows if row["label"] != "phishing"]
    bank_rows, eval_rows = phish[: len(phish) // 2], phish[len(phish) // 2:]

    bank = dom.Bank()
    banked = 0
    for row in bank_rows:
        parsed = parse_email(row["raw"].encode() if isinstance(row["raw"], str) else row["raw"])
        template = dom.signature(parsed.html_body)
        if template:
            bank.add(template)
            banked += 1

    scored = []
    for row in eval_rows:
        raw = row["raw"].encode() if isinstance(row["raw"], str) else row["raw"]
        parsed = parse_email(raw)
        template = dom.signature(parsed.html_body)
        match = bank.best(template)
        analysis = analyze_bytes(raw)
        scored.append({"truth": True, "score": match.score, "engine": analysis.verdict == "malicious"})
    for row in ham:
        raw = row["raw"].encode() if isinstance(row["raw"], str) else row["raw"]
        parsed = parse_email(raw)
        template = dom.signature(parsed.html_body)
        match = bank.best(template)
        analysis = analyze_bytes(raw)
        scored.append({"truth": False, "score": match.score, "engine": analysis.verdict == "malicious"})

    threshold = dom.TEMPLATE_THRESHOLD
    at_threshold = confusion([(row["truth"], row["score"] >= threshold) for row in scored])
    engine = confusion([(row["truth"], row["engine"]) for row in scored])
    union = confusion([(row["truth"], row["engine"] or row["score"] >= threshold) for row in scored])
    sweep = []
    for cut in (0.35, 0.45, 0.55, 0.65, 0.75, 0.85):
        row = confusion([(r["truth"], r["score"] >= cut) for r in scored])
        row["threshold"] = cut
        sweep.append(row)
    gained = sum(1 for row in scored if row["truth"] and not row["engine"] and row["score"] >= threshold)
    cost = sum(1 for row in scored if not row["truth"] and row["score"] >= threshold and not row["engine"])

    payload = {
        "pack": args.pack,
        "bank_messages": len(bank_rows),
        "bank_templates": len(bank.templates),
        "evaluated": len(scored),
        "threshold": threshold,
        "template_only": at_threshold,
        "engine_only": engine,
        "engine_or_template": union,
        "incremental": {"phishing_caught_that_engine_missed": gained,
                        "extra_false_positives": cost},
        "sweep": sweep,
        "note": ("Bank is the first half of the pack's phishing messages; the "
                 "evaluation set is the second half plus every ham message. The "
                 "300-message gate pack, not the 5,116-message held-out split."),
    }
    os.makedirs(os.path.dirname(args.out), exist_ok=True)
    with open(args.out, "w", encoding="utf-8") as fh:
        json.dump(payload, fh, indent=2)
        fh.write("\n")
    print(json.dumps({k: payload[k] for k in ("bank_templates", "evaluated", "threshold",
                                              "template_only", "engine_only", "engine_or_template",
                                              "incremental")}, indent=2))
    print(f"wrote {args.out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
