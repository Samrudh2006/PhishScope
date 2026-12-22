"""Compare PhishScope against an external filter on the same messages.

Runs every message through `spamc` (SpamAssassin) or `rspamc` (rspamd) if the
binary is installed, and prints the same precision/recall/F1 table that
scripts/report_eval.py produces for PhishScope.

    python3 tools/compare_external.py --pack data/pack --tool spamc
    python3 tools/compare_external.py --pack data/pack --tool rspamc

Neither tool is installed in the environment this repository was built in, so
the README quotes no numbers for them. This script exists so the row can be
filled honestly on a machine that has them.

Notes:
- spamc needs a running spamd; start one with `spamassassin -d --local`.
- The decision rule differs per tool: SpamAssassin flags at score >= 5 by
  default, rspamd at action `reject` or `add header`. Both are configurable
  below so the comparison is stated, not implied.
"""

from __future__ import annotations

import argparse
import json
import os
import shutil
import struct
import subprocess
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from phishscope.analyzer import analyze_bytes


def iter_pack(pack_path, index):
    with open(pack_path, "rb") as fh:
        for record in index:
            fh.seek(record["offset"])
            head = fh.read(4)
            if len(head) < 4:
                continue
            (length,) = struct.unpack("<I", head)
            yield record, fh.read(length)


def load(pack_dir):
    summary = json.load(open(os.path.join(pack_dir, "summary.json")))
    for name, stats in summary.items():
        if stats.get("missing"):
            continue
        index = json.load(open(os.path.join(pack_dir, f"{name}.index.json")))
        for record, raw in iter_pack(os.path.join(pack_dir, f"{name}.pack"), index):
            yield record, raw


def run_spamc(raw: bytes, binary: str) -> float | None:
    try:
        result = subprocess.run([binary, "-R"], input=raw, capture_output=True, timeout=30)
    except (OSError, subprocess.TimeoutExpired):
        return None
    for line in result.stdout.decode("latin-1", "replace").splitlines():
        if line.startswith("Spam:"):
            parts = line.split(";")
            for part in parts:
                if "score=" in part:
                    try:
                        return float(part.split("score=")[1].split("/")[0].strip())
                    except (IndexError, ValueError):
                        return None
    return None


def run_rspamc(raw: bytes, binary: str) -> float | None:
    try:
        result = subprocess.run([binary, "-j", "stat"], input=raw, capture_output=True, timeout=30)
    except (OSError, subprocess.TimeoutExpired):
        return None
    try:
        payload = json.loads(result.stdout.decode("utf-8", "replace"))
        return float(payload.get("score", 0.0))
    except (json.JSONDecodeError, TypeError, ValueError):
        return None


def metrics(rows, threshold):
    tp = sum(1 for label, value in rows if label == "phishing" and value >= threshold)
    fp = sum(1 for label, value in rows if label != "phishing" and value >= threshold)
    fn = sum(1 for label, value in rows if label == "phishing" and value < threshold)
    precision = tp / (tp + fp) if tp + fp else 0.0
    recall = tp / (tp + fn) if tp + fn else 0.0
    f1 = 2 * precision * recall / (precision + recall) if precision + recall else 0.0
    return {"tp": tp, "fp": fp, "fn": fn, "precision": round(precision, 4),
            "recall": round(recall, 4), "f1": round(f1, 4)}


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--pack", default="data/pack")
    parser.add_argument("--tool", choices=["spamc", "rspamc"], default="spamc")
    parser.add_argument("--threshold", type=float, default=5.0)
    parser.add_argument("--limit", type=int, default=500)
    parser.add_argument("--out", default="eval/results/external_comparison.json")
    args = parser.parse_args()

    binary = shutil.which(args.tool)
    if not binary:
        print(f"{args.tool} is not installed; nothing measured.", file=sys.stderr)
        return 2

    runner = run_spamc if args.tool == "spamc" else run_rspamc
    external, phishscope, skipped = [], [], 0
    for index, (record, raw) in enumerate(load(args.pack)):
        if index >= args.limit:
            break
        score = runner(raw, binary)
        if score is None:
            skipped += 1
            continue
        external.append((record["label"], score))
        phishscope.append((record["label"], analyze_bytes(raw, source=record["id"]).score))

    payload = {
        "tool": args.tool,
        "version": subprocess.run([binary, "--version"], capture_output=True).stdout.decode("utf-8", "replace").strip(),
        "threshold": args.threshold,
        "messages": len(external),
        "skipped": skipped,
        "external": metrics(external, args.threshold),
        "phishscope": metrics(phishscope, json.load(open("phishscope/weights.json"))["thresholds"]["malicious"]),
    }
    os.makedirs(os.path.dirname(args.out) or ".", exist_ok=True)
    json.dump(payload, open(args.out, "w", encoding="utf-8"), indent=2)
    print(json.dumps(payload, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
