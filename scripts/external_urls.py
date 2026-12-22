"""External validation of the link scorer on live public data.

What this measures, and what it does not
----------------------------------------
PhishScope's product is message triage: it reads headers, body, links and
attachments. A URL feed cannot test the header or body logic at all. What it
*can* test, honestly, is the link scorer - the part that decides whether a URL in
a message is risky - against ground truth that was produced outside this project:
URLs published as live phishing by OpenPhish, and real high-traffic domains from
the Tranco list.

So this script reports a **URL-level** result, and the README and docs keep it
separate from the message-level numbers. No message-level claim is made from it.

Inputs are not committed: the feeds are downloaded by the operator and the
aggregate numbers are what get published. Fetch dates and counts are recorded in
the output so the result can be reproduced on the same day's data.

    curl -sL -o /tmp/openphish.txt https://openphish.com/feed.txt
    curl -sL -o /tmp/tranco.csv "https://tranco-list.eu/download/<list_id>/100000"
    python3 scripts/external_urls.py --phishing /tmp/openphish.txt --benign /tmp/tranco.csv
"""

from __future__ import annotations

import argparse
import datetime as dt
import json
import os
import random
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from phishscope.urls import URLRecord, analyze_url

HIGH_RISK = 10  # the threshold content.py uses for "high_risk_link"
SEED = 20261223


def load_phishing(path: str) -> list[str]:
    urls = []
    with open(path, "r", encoding="utf-8", errors="replace") as fh:
        for line in fh:
            line = line.strip()
            if line and not line.startswith("#"):
                urls.append(line)
    return urls


def load_benign(path: str, limit: int) -> list[str]:
    domains = []
    with open(path, "r", encoding="utf-8", errors="replace") as fh:
        for line in fh:
            parts = line.strip().split(",")
            if len(parts) >= 2:
                domains.append(parts[1])
            if len(domains) >= limit:
                break
    return [f"https://{domain}/" for domain in domains]


def score(urls: list[str]) -> list[dict]:
    out = []
    for raw in urls:
        record = URLRecord(raw=raw, source="external")
        try:
            analyze_url(record)
        except Exception as exc:  # a bad URL must not stop the run
            out.append({"url": raw, "score": 0, "flags": [], "error": type(exc).__name__})
            continue
        out.append({"url": raw, "score": record.score, "flags": list(record.flags)})
    return out


def summarise(rows: list[dict], label: str) -> dict:
    flagged = [row for row in rows if row["score"] >= HIGH_RISK]
    flag_counts: dict[str, int] = {}
    for row in rows:
        for flag in row["flags"]:
            flag_counts[flag] = flag_counts.get(flag, 0) + 1
    return {
        "label": label,
        "n": len(rows),
        "flagged": len(flagged),
        "flag_rate": round(len(flagged) / len(rows), 4) if rows else None,
        "median_score": sorted(row["score"] for row in rows)[len(rows) // 2] if rows else None,
        "top_flags": sorted(flag_counts.items(), key=lambda item: -item[1])[:8],
    }


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--phishing", required=True, help="OpenPhish feed file")
    parser.add_argument("--benign", required=True, help="Tranco CSV file")
    parser.add_argument("--benign-cap", type=int, default=100000)
    parser.add_argument("--sample", type=int, default=300)
    parser.add_argument("--out", default="eval/results/external_urls.json")
    parser.add_argument("--rows-out", default="eval/results/external_urls_rows.json",
                        help="per-URL scores, so a rule change can be compared on the same URLs")
    args = parser.parse_args()

    rng = random.Random(SEED)
    phishing_urls = load_phishing(args.phishing)
    benign_urls = load_benign(args.benign, args.benign_cap)
    if len(phishing_urls) > args.sample:
        phishing_urls = rng.sample(phishing_urls, args.sample)
    if len(benign_urls) > args.sample:
        benign_urls = rng.sample(benign_urls, args.sample)

    phishing_rows = score(phishing_urls)
    benign_rows = score(benign_urls)
    phishing = summarise(phishing_rows, "phishing")
    benign = summarise(benign_rows, "benign")

    tp = phishing["flagged"]
    fn = phishing["n"] - tp
    fp = benign["flagged"]
    tn = benign["n"] - fp
    precision = tp / (tp + fp) if tp + fp else None
    recall = tp / (tp + fn) if tp + fn else None
    fpr = fp / (fp + tn) if fp + tn else None

    sweep = []
    for threshold in (1, 2, 3, 5, 8, 10, 15, 20):
        p_tp = sum(1 for row in phishing_rows if row["score"] >= threshold)
        p_fp = sum(1 for row in benign_rows if row["score"] >= threshold)
        sweep.append({
            "threshold": threshold,
            "phishing_recall": round(p_tp / len(phishing_rows), 4) if phishing_rows else None,
            "benign_false_positive_rate": round(p_fp / len(benign_rows), 4) if benign_rows else None,
        })

    result = {
        "sweep": sweep,
        "task": "URL-level link scoring (not message triage)",
        "what_this_is": ("Each URL is scored by phishscope.urls.analyze_url in isolation. "
                         "Header, body and attachment logic is not exercised, and no "
                         "message-level claim follows from this."),
        "threshold": HIGH_RISK,
        "threshold_note": "the score content.py uses to call a link high-risk",
        "fetched": dt.date.today().isoformat(),
        "seed": SEED,
        "datasets": {
            "phishing": {
                "name": "OpenPhish public feed",
                "url": "https://openphish.com/feed.txt",
                "terms": "free public feed; commercial use requires a licence from OpenPhish",
                "available": len(phishing_urls),
            },
            "benign": {
                "name": "Tranco list (top 100k)",
                "url": "https://tranco-list.eu/",
                "terms": "research list, free to use with attribution",
                "available": len(benign_urls),
            },
        },
        "phishing": phishing,
        "benign": benign,
        "confusion": {"tp": tp, "fp": fp, "tn": tn, "fn": fn},
        "precision": round(precision, 4) if precision is not None else None,
        "recall": round(recall, 4) if recall is not None else None,
        "false_positive_rate": round(fpr, 4) if fpr is not None else None,
    }
    os.makedirs(os.path.dirname(args.out) or ".", exist_ok=True)
    with open(args.rows_out, "w", encoding="utf-8") as fh:
        json.dump({"fetched": result["fetched"], "rows": phishing_rows + benign_rows}, fh)
        fh.write("\n")
    with open(args.out, "w", encoding="utf-8") as fh:
        json.dump(result, fh, indent=1, sort_keys=True)
        fh.write("\n")
    print(f"phishing flagged {tp}/{phishing['n']}, benign flagged {fp}/{benign['n']} "
          f"-> precision {result['precision']}, recall {result['recall']}, FPR {result['false_positive_rate']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
