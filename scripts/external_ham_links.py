"""What the link scorer costs on legitimate mail.

The external URL check (scripts/external_urls.py) samples bare domains from
Tranco, so it has no paths. Every heuristic that keys on the path, the query
string or a subdomain label therefore looks free there. This script measures
the other side: links that actually arrived in legitimate mail, taken from the
ham corpora in this repo, scored one by one.

It reports, per corpus, how many messages carry at least one link at or above
the high-risk cutoff, and how often each flag fires. Compare two commits by
keeping the rows file each run writes:

    python3 scripts/external_ham_links.py --rows-out /tmp/ham_links_head.json
    # git stash / check out the older engine
    python3 scripts/external_ham_links.py --rows-out /tmp/ham_links_old.json

A flag that only pays for itself on the phishing side shows up here as a jump
in `messages_with_high_risk_link`.
"""

from __future__ import annotations

import argparse
import email
import glob
import json
import os
import re
import sys
from collections import Counter, defaultdict

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from phishscope.urls import URLRecord, analyze_url

HIGH_RISK = 10
URL_RE = re.compile(r'https?://[^\s<>"\'\)\]\}]{4,200}', re.I)
DEFAULT_DIRS = ("easy_ham", "easy_ham_2", "hard_ham", "modern_ham")


def links_in(path: str, limit_bytes: int) -> list[str]:
    raw = open(path, "rb").read()[:limit_bytes]
    try:
        msg = email.message_from_bytes(raw)
    except Exception:
        return []
    found: list[str] = []
    for part in msg.walk():
        if part.get_content_maintype() != "text":
            continue
        try:
            body = part.get_payload(decode=True).decode("utf-8", "replace")
        except Exception:
            continue
        for url in URL_RE.findall(body)[:40]:
            url = url.rstrip(".,;:")
            if url not in found:
                found.append(url)
    return found


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--data-dir", default="data/raw")
    parser.add_argument("--dirs", nargs="*", default=list(DEFAULT_DIRS))
    parser.add_argument("--per-dir", type=int, default=800,
                        help="messages sampled per corpus, sorted by filename")
    parser.add_argument("--bytes", type=int, default=200_000)
    parser.add_argument("--out", default="eval/results/ham_link_cost.json")
    parser.add_argument("--rows-out", default="eval/results/ham_link_rows.json")
    args = parser.parse_args()

    messages: list[dict] = []
    unique: dict[str, tuple[int, list[str]]] = {}
    for name in args.dirs:
        paths = [p for p in sorted(glob.glob(os.path.join(args.data_dir, name, "*")))
                 if os.path.isfile(p)][: args.per_dir]
        for path in paths:
            urls = links_in(path, args.bytes)
            for url in urls:
                if url not in unique:
                    record = URLRecord(raw=url, source="ham")
                    try:
                        analyze_url(record)
                        unique[url] = (record.score, list(record.flags))
                    except Exception:
                        unique[url] = (0, ["error"])
            messages.append({"corpus": name, "message": os.path.basename(path), "urls": urls})

    rows = [{"url": url, "score": score, "flags": flags}
            for url, (score, flags) in sorted(unique.items())]
    scores = {row["url"]: row for row in rows}

    per_corpus: dict[str, dict] = defaultdict(lambda: {"messages": 0, "with_links": 0,
                                                       "with_high_risk_link": 0})
    for msg in messages:
        bucket = per_corpus[msg["corpus"]]
        bucket["messages"] += 1
        if msg["urls"]:
            bucket["with_links"] += 1
        if any(scores[u]["score"] >= HIGH_RISK for u in msg["urls"]):
            bucket["with_high_risk_link"] += 1

    flag_counts = Counter(flag for row in rows for flag in row["flags"])
    total_msgs = sum(b["messages"] for b in per_corpus.values())
    total_high = sum(b["with_high_risk_link"] for b in per_corpus.values())
    result = {
        "task": ("link scorer measured on links that arrived in legitimate mail "
                 "(ham corpora in this repo) - the benign-with-paths counterpart "
                 "to the Tranco sample"),
        "threshold": HIGH_RISK,
        "per_corpus": dict(per_corpus),
        "messages": total_msgs,
        "messages_with_high_risk_link": total_high,
        "message_rate": round(total_high / total_msgs, 4) if total_msgs else None,
        "unique_links": len(rows),
        "flag_counts": dict(flag_counts.most_common()),
    }
    os.makedirs(os.path.dirname(args.out) or ".", exist_ok=True)
    with open(args.out, "w", encoding="utf-8") as fh:
        json.dump(result, fh, indent=1, sort_keys=True)
        fh.write("\n")
    with open(args.rows_out, "w", encoding="utf-8") as fh:
        json.dump(rows, fh)
        fh.write("\n")
    print(f"{total_high}/{total_msgs} ham messages carry a link at or above {HIGH_RISK} "
          f"({result['message_rate']}); {len(rows)} unique links scored")
    for name, bucket in sorted(per_corpus.items()):
        print(f"  {name}: {bucket['with_high_risk_link']}/{bucket['messages']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
