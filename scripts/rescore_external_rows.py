"""Re-score the committed external URL sample with the current link scorer.

The external check is fetched live from OpenPhish and Tranco, and the fetch is
not always available: the public feed answered with a handful of lines the last
time this was run. The sample itself is committed - 300 phishing URLs and 300
top-100k domains, with the day they were fetched - so a change to the link scorer
can still be measured on exactly the same URLs, offline, and the numbers stay
comparable with the ones already published.

This rewrites `eval/results/external_urls.json` from
`eval/results/external_urls_rows.json` and updates the rows' scores in place.

    python3 scripts/rescore_external_rows.py
"""

from __future__ import annotations

import json
import os
import sys
from collections import Counter

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from phishscope.urls import URLRecord, analyze_url  # noqa: E402

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
ROWS = os.path.join(ROOT, "eval", "results", "external_urls_rows.json")
OUT = os.path.join(ROOT, "eval", "results", "external_urls.json")
HIGH_RISK = 10


def score(url: str) -> dict:
    record = analyze_url(URLRecord(raw=url, source="manual"))
    return {"url": url, "score": record.score, "flags": [f["code"] if isinstance(f, dict) else f for f in record.flags]}


def summarise(rows: list[dict], label: str) -> dict:
    flagged = [row for row in rows if row["score"] >= HIGH_RISK]
    counts: Counter = Counter()
    for row in rows:
        counts.update(row["flags"])
    return {
        "label": label,
        "n": len(rows),
        "flagged": len(flagged),
        "flag_rate": round(len(flagged) / len(rows), 4) if rows else None,
        "median_score": sorted(row["score"] for row in rows)[len(rows) // 2] if rows else None,
        "top_flags": counts.most_common(5),
    }


def main() -> int:
    with open(ROWS, encoding="utf-8") as fh:
        payload = json.load(fh)
    previous = json.load(open(OUT, encoding="utf-8")) if os.path.exists(OUT) else {}
    rows = payload["rows"]
    scored = [score(row["url"]) for row in rows]
    half = len(scored) // 2
    phishing_rows, benign_rows = scored[:half], scored[half:]
    phishing = summarise(phishing_rows, "phishing")
    benign = summarise(benign_rows, "benign")
    tp = sum(1 for row in phishing_rows if row["score"] >= HIGH_RISK)
    fp = sum(1 for row in benign_rows if row["score"] >= HIGH_RISK)
    result = {
        "fetched": payload.get("fetched"),
        "datasets": previous.get("datasets", {}),
        "thresholds": previous.get("thresholds", {}),
        "phishing": phishing,
        "benign": benign,
        "confusion": {
            "tp": tp, "fp": fp,
            "fn": len(phishing_rows) - tp, "tn": len(benign_rows) - fp,
        },
        "false_positive_rate": round(fp / len(benign_rows), 4) if benign_rows else 0.0,
        "note": (
            "Re-scored offline on the committed sample with the current link scorer "
            "(scripts/rescore_external_rows.py); the URLs are the ones fetched on the "
            "date above, so the numbers are comparable with the earlier run."
        ),
    }
    for key in ("recall_at_thresholds", "precision"):
        if key in previous:
            result[key] = previous[key]
    with open(OUT, "w", encoding="utf-8") as fh:
        json.dump(result, fh, indent=1, sort_keys=True)
        fh.write("\n")
    with open(ROWS, "w", encoding="utf-8") as fh:
        json.dump({"fetched": payload.get("fetched"), "rows": scored}, fh, indent=1)
        fh.write("\n")
    print(f"phishing flagged {tp}/{len(phishing_rows)} ({result['phishing']['flag_rate']}), "
          f"benign flagged {fp}/{len(benign_rows)} ({result['false_positive_rate']})")
    print(f"wrote {os.path.relpath(OUT, ROOT)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
