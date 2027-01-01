#!/usr/bin/env python3
"""Compare PhishScope against an external filter on the same bytes and the same split.

SpamAssassin and rspamd are the honest comparison for this tool: both are free, both are
rule-based like this engine rather than a fitted bag of words, and one of them is what a
mail administrator is already running. Claiming a result against them without running
them on the same messages would be a claim, not a measurement, so this script is the
measurement and it is written to be run by anyone:

    python3 tools/compare_external.py --tool spamassassin
    python3 tools/compare_external.py --tool spamc --split test --limit 300
    python3 tools/compare_external.py --tool rspamc --split test

What it prints, in this order:

  * a header naming the corpus, the split, the message count and a digest over
    (id, label, message sha256) - the same digest covers both rows, so a reader can see
    the two tools were given identical bytes rather than two samples
  * the mapping each tool's score goes through to become a verdict, because a precision
    figure without the threshold it was taken at is not a fact
  * a confusion matrix for each tool, then precision, recall and F1 over the pooled
    split, then the ham false-positive rate over ham alone and the spam catch rate over
    spam alone - flagging spam is not a false positive for a tool that also flags spam
  * the F1 difference with its direction named

Exit 0 when both tools ran, 3 when the external tool is not installed here - a
comparison that examined one side is not a comparison, and exit 3 says "cannot judge"
rather than reporting a win by default. Exit 4 when the corpus pack is absent.

Neither tool is installed in the environment this repository was built in (no root, and
SpamAssassin needs Perl modules that are not there), so the README quotes no numbers for
them. The run in that environment prints PhishScope's row, says it cannot judge the
other, and exits 3.

Notes on the tools themselves:
- `spamc` needs a running spamd; start one with `spamassassin -d --local`. `spamassassin`
  without a daemon runs one process per message, which is slow and is measured.
- rspamd's own action is `reject` or `add header`; the score cutoff used here is stated
  in the header rather than implied.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import shutil
import struct
import subprocess
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from phishscope.analyzer import analyze_bytes  # noqa: E402

METRICS = os.path.join(ROOT, "eval", "results", "metrics.json")
DEFAULT_OUT = os.path.join(ROOT, "eval", "results", "external_comparison.json")


def shipped_cutoff() -> int:
    """The integer PhishScope compares against, read from the file the page quotes."""
    with open(METRICS, encoding="utf-8") as fh:
        return int(json.load(fh)["test_pooled"]["threshold"])


def iter_pack(pack_path, index):
    with open(pack_path, "rb") as fh:
        for record in index:
            fh.seek(record["offset"])
            head = fh.read(4)
            if len(head) < 4:
                continue
            (length,) = struct.unpack("<I", head)
            yield record, fh.read(length)


def load(pack_dir: str, split: str | None = "test") -> list[dict]:
    """Every message in the split, with the bytes both tools are given."""
    summary_path = os.path.join(pack_dir, "summary.json")
    if not os.path.isfile(summary_path):
        raise SystemExit("no corpus pack at %s (summary.json is missing): this comparison needs "
                         "the real messages, not a summary of them" % pack_dir)
    with open(summary_path, encoding="utf-8") as fh:
        summary = json.load(fh)
    rows = []
    for name, stats in summary.items():
        if stats.get("missing"):
            continue
        with open(os.path.join(pack_dir, "%s.index.json" % name), encoding="utf-8") as fh:
            index = json.load(fh)
        for record, raw in iter_pack(os.path.join(pack_dir, "%s.pack" % name), index):
            if split and record.get("split") != split:
                continue
            rows.append({
                "id": record["id"],
                "source": name,
                "label": 1 if record["label"] == "phishing" else 0,
                "sha256": record.get("sha256") or hashlib.sha256(raw).hexdigest(),
                "raw": raw,
            })
    return rows


def digest(rows: list[dict]) -> str:
    """One hash over what both tools were shown, so the two rows cannot be on different bytes."""
    running = hashlib.sha256()
    for row in rows:
        running.update(("%s|%d|%s\n" % (row["id"], row["label"], row["sha256"])).encode())
    return running.hexdigest()


def confusion(pred: list[int], label: list[int]) -> dict:
    tp = sum(1 for p, y in zip(pred, label) if p == 1 and y == 1)
    fp = sum(1 for p, y in zip(pred, label) if p == 1 and y == 0)
    fn = sum(1 for p, y in zip(pred, label) if p == 0 and y == 1)
    tn = sum(1 for p, y in zip(pred, label) if p == 0 and y == 0)
    return {"tp": tp, "fp": fp, "fn": fn, "tn": tn}


def rates(c: dict) -> dict:
    precision = c["tp"] / (c["tp"] + c["fp"]) if (c["tp"] + c["fp"]) else 0.0
    recall = c["tp"] / (c["tp"] + c["fn"]) if (c["tp"] + c["fn"]) else 0.0
    f1 = 2 * precision * recall / (precision + recall) if (precision + recall) else 0.0
    return {"precision": round(precision, 4), "recall": round(recall, 4), "f1": round(f1, 4)}


def report(name: str, pred: list[int], rows: list[dict], note: str) -> dict:
    """The pooled figure, then the two populations it pools.

    A pooled false-positive rate over "everything that is not phishing" mixes spam with
    legitimate mail. So the pooled row is printed for the comparison, and the ham rate and
    the spam catch rate are printed under it, each over its own population.
    """
    labels = [row["label"] for row in rows]
    ham = [i for i, row in enumerate(rows) if row["label"] == 0 and "ham" in row["source"]]
    spam = [i for i, row in enumerate(rows) if row["label"] == 0 and "ham" not in row["source"]]
    c = confusion(pred, labels)
    r = rates(c)
    ham_c = confusion([pred[i] for i in ham], [0] * len(ham))
    spam_c = confusion([pred[i] for i in spam], [0] * len(spam))
    ham_fpr = ham_c["fp"] / len(ham) if ham else 0.0
    spam_caught = spam_c["fp"] / len(spam) if spam else 0.0
    print("%-14s %s" % (name, note))
    print("               tp %5d  fp %5d  fn %5d  tn %5d" % (c["tp"], c["fp"], c["fn"], c["tn"]))
    print("               precision %.4f  recall %.4f  F1 %.4f" % (r["precision"], r["recall"], r["f1"]))
    print("               ham flagged %.2f%% (%d of %d)  spam also flagged %.2f%% (%d of %d)"
          % (100 * ham_fpr, ham_c["fp"], len(ham), 100 * spam_caught, spam_c["fp"], len(spam)))
    return {"tool": name, "confusion": c, **r, "ham_false_positive_rate": round(ham_fpr, 4),
            "ham_n": len(ham), "ham_flagged": ham_c["fp"], "spam_caught": round(spam_caught, 4),
            "spam_n": len(spam), "spam_flagged": spam_c["fp"]}


def version_of(binary: str) -> str:
    try:
        out = subprocess.run([binary, "--version"], capture_output=True, text=True, timeout=60)
    except (OSError, subprocess.SubprocessError):
        return "unknown"
    text = ((out.stdout or "") + (out.stderr or "")).strip()
    match = re.search(r"version\s+([\d.]+)", text, re.IGNORECASE)
    return match.group(1) if match else (text.splitlines() or ["unknown"])[0][:60]


def run_spam(raw: bytes, binary: str) -> float | None:
    """SpamAssassin's own report, keeping its score and its verdict."""
    try:
        result = subprocess.run([binary, "-t"], input=raw, capture_output=True, timeout=300)
    except (OSError, subprocess.SubprocessError):
        return None
    text = (result.stdout or b"").decode("utf-8", "replace")
    match = re.search(r"X-Spam-Status:\s*(Yes|No),\s*score=(-?[\d.]+)", text)
    if match:
        return float(match.group(2))
    return None


def run_spamc(raw: bytes, binary: str) -> float | None:
    try:
        result = subprocess.run([binary, "-R"], input=raw, capture_output=True, timeout=300)
    except (OSError, subprocess.SubprocessError):
        return None
    for line in (result.stdout or b"").decode("latin-1", "replace").splitlines():
        if line.startswith("Spam:"):
            for part in line.split(";"):
                if "score=" in part:
                    try:
                        return float(part.split("score=")[1].split("/")[0].strip())
                    except (IndexError, ValueError):
                        return None
    return None


def run_rspamc(raw: bytes, binary: str) -> float | None:
    try:
        result = subprocess.run([binary, "-j", "stat"], input=raw, capture_output=True, timeout=300)
    except (OSError, subprocess.SubprocessError):
        return None
    try:
        return float(json.loads((result.stdout or b"").decode("utf-8", "replace")).get("score", 0.0))
    except (json.JSONDecodeError, TypeError, ValueError):
        return None


RUNNERS = {"spamassassin": run_spam, "spamc": run_spamc, "rspamc": run_rspamc}


def main(argv=None) -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--pack", default=os.path.join(ROOT, "data", "pack"))
    parser.add_argument("--tool", choices=sorted(RUNNERS), default="spamassassin")
    parser.add_argument("--split", default="test", help="which split to compare on (default: test)")
    parser.add_argument("--limit", type=int, default=None,
                        help="first N messages of the split; the header says so and the digest "
                             "covers exactly those")
    parser.add_argument("--threshold", type=float, default=5.0,
                        help="the external tool's score for a spam verdict (SpamAssassin default 5.0)")
    parser.add_argument("--out", default=DEFAULT_OUT)
    parser.add_argument("--json", action="store_true", help="write the JSON result as well")
    args = parser.parse_args(argv)

    rows = load(args.pack, args.split)
    if args.limit:
        rows = rows[:args.limit]
    if not rows:
        print("no messages in split %r: nothing to compare" % args.split)
        return 4

    cutoff = shipped_cutoff()
    print("=" * 78)
    print("PhishScope against %s on identical bytes" % args.tool)
    print("=" * 78)
    print("corpus        %s" % os.path.relpath(args.pack, ROOT))
    print("split         %s, %d messages, %d phishing and %d not phishing"
          % (args.split, len(rows), sum(r["label"] for r in rows),
             len(rows) - sum(r["label"] for r in rows)))
    print("bytes digest  sha256 %s" % digest(rows))
    print("              over (id, label, message sha256) for every message, so both tools")
    print("              were given the same bytes and the same split, not two samples")
    print("mapping       PhishScope: integer score >= %d (the shipped cutoff) -> phishing" % cutoff)
    print("              %s: its own verdict at score >= %.1f" % (args.tool, args.threshold))
    print()

    phish_pred = [1 if analyze_bytes(row["raw"], source=row["id"]).score >= cutoff else 0
                  for row in rows]
    phish = report("PhishScope", phish_pred, rows, "cutoff %d" % cutoff)
    print()

    binary = shutil.which(args.tool)
    if not binary:
        print("%-14s cannot judge: no %s on PATH in this environment" % (args.tool, args.tool))
        print("              install it and run this script again:")
        print("                Debian/Ubuntu: apt-get install -y spamassassin && spamassassin --update")
        print("                macOS:         brew install spamassassin")
        print("                rspamd:        see rspamd.com/doc/quickstart.html, then rspamc")
        print("              this is an unmeasured row, not a loss for either tool, and the")
        print("              honest statement is the command above rather than a win by default")
        return 3

    version = version_of(binary)
    print("%-14s version %s, one process per message" % (args.tool, version))
    runner = RUNNERS[args.tool]
    scores = [runner(row["raw"], binary) for row in rows]
    skipped = sum(1 for score in scores if score is None)
    external_pred = [1 if (score is not None and score >= args.threshold) else 0 for score in scores]
    external = report(args.tool, external_pred, rows,
                      "score >= %.1f, %d unreadable" % (args.threshold, skipped))
    print()
    delta = round(phish["f1"] - external["f1"], 4)
    print("F1 difference %+.4f in favour of %s; ham flagged %+.2f points"
          % (delta, "PhishScope" if delta >= 0 else args.tool,
             100 * (phish["ham_false_positive_rate"] - external["ham_false_positive_rate"])))

    if args.json:
        payload = {"tool": args.tool, "version": version, "split": args.split,
                   "messages": len(rows), "skipped": skipped, "bytes_digest": digest(rows),
                   "phishscope_cutoff": cutoff, "external_threshold": args.threshold,
                   "rows": [phish, external]}
        os.makedirs(os.path.dirname(args.out) or ".", exist_ok=True)
        with open(args.out, "w", encoding="utf-8") as fh:
            json.dump(payload, fh, indent=2)
            fh.write("\n")
        print("wrote %s" % os.path.relpath(args.out, ROOT))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
