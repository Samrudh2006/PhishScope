"""Measure campaign grouping on real mail, including where it over-merges.

Two questions, measured separately:

1. Does the grouping find waves in real phishing mail?
   On the committed 300-message gate pack and on the phishing_pot corpus, how
   many messages collapse into campaigns of two or more, how large the largest
   campaign is, and which evidence did the grouping.

2. Does it merge things that are not one wave?
   The gate pack carries labels, so a campaign holding both phishing and ham is
   evidence of an over-merge, and so is a campaign built only from ham: real
   mailing-list mail shares subjects and paths across unrelated senders. That
   number is the cost side of the feature and it is reported whether or not it
   is flattering.

Both sources are real public mail. The gate pack is in the repository; the
phishing_pot corpus is downloaded as docs/DATASET.md describes and is not
vendored, so the phishing_pot block is skipped when it is absent rather than
being estimated.

    python3 scripts/measure_campaigns.py
    python3 scripts/measure_campaigns.py --phishing-pot data/raw/phishing_pot/email
"""

from __future__ import annotations

import argparse
import gzip
import json
import os
import sys
import time
from collections import Counter

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from phishscope import campaign
from phishscope.analyzer import analyze_bytes

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
GATE_PACK = os.path.join(ROOT, "tests", "fixtures", "gate_pack.jsonl.gz")
DEFAULT_POT = os.path.join(ROOT, "data", "raw", "phishing_pot", "email")


def load_pack(path: str) -> list[dict]:
    opener = gzip.open if path.endswith(".gz") else open
    with opener(path, "rt", encoding="utf-8") as fh:
        return [json.loads(line) for line in fh if line.strip()]


def items_for(raws: list[tuple[str, bytes, str]]) -> list[dict]:
    """(id, raw, label) -> the rows campaign.cluster groups."""
    out = []
    for ident, raw, label in raws:
        analysis = analyze_bytes(raw)
        out.append(
            {
                "id": ident,
                "keys": campaign.keys(analysis),
                "label": label,
                "score": analysis.score,
            }
        )
    return out


def summarise(items: list[dict], campaigns: list[dict]) -> dict:
    multi = [c for c in campaigns if c["size"] > 1]
    in_waves = sum(c["size"] for c in multi)
    mixed = [c for c in campaigns if len(c["labels"]) > 1]
    evidence = Counter()
    for row in multi:
        for kind in row["evidence"]:
            evidence[kind] += 1
    # split the wave count by what grouped it: a copied artefact (the same page,
    # file or URL path) or only a shared subject line within one sender domain
    artefact = [c for c in multi if set(c["evidence"]) & {"kit", "file", "path"}]
    subject_only = [c for c in multi if not (set(c["evidence"]) & {"kit", "file", "path"})]
    return {
        "messages": len(items),
        "campaigns": len(campaigns),
        "largest": campaigns[0]["size"] if campaigns else 0,
        "in_multi_message_campaigns": in_waves,
        "share_in_multi_message_campaigns": round(in_waves / len(items), 4) if items else 0.0,
        "single_message_campaigns": len(campaigns) - len(multi),
        "evidence_on_multi_message_campaigns": dict(evidence),
        "waves_grouped_by_a_copied_artefact": {
            "campaigns": len(artefact),
            "messages": sum(c["size"] for c in artefact),
        },
        "waves_grouped_by_subject_and_sender_only": {
            "campaigns": len(subject_only),
            "messages": sum(c["size"] for c in subject_only),
        },
        "campaigns_holding_more_than_one_label": len(mixed),
        "messages_in_mixed_campaigns": sum(c["size"] for c in mixed),
        "mixed_examples": [
            {"id": c["id"], "size": c["size"], "labels": c["labels"], "evidence": sorted(c["evidence"])}
            for c in mixed[:5]
        ],
        "largest_campaigns": [
            {
                "id": c["id"],
                "size": c["size"],
                "evidence": c["evidence"],
                "senders": c["senders"][:4],
            }
            for c in campaigns[:5]
        ],
    }


def measure_pack(path: str) -> dict:
    rows = load_pack(path)
    raws = [(f"gate-{index}", row["raw"].encode() if isinstance(row["raw"], str) else row["raw"],
             row["label"]) for index, row in enumerate(rows)]
    items = items_for(raws)
    campaigns = campaign.cluster(items)
    result = summarise(items, campaigns)
    result["source"] = os.path.relpath(path, ROOT)
    result["labels"] = dict(Counter(item["label"] for item in items))
    # the same grouping restricted to the ham messages: a wave of ham is a
    # mailing list, not a campaign, so this is the false-merge floor
    ham = [item for item in items if item["label"] == "ham"]
    ham_campaigns = campaign.cluster(ham)
    result["ham_only"] = {
        "messages": len(ham),
        "campaigns": len(ham_campaigns),
        "largest": ham_campaigns[0]["size"] if ham_campaigns else 0,
        "in_multi_message_campaigns": sum(c["size"] for c in ham_campaigns if c["size"] > 1),
    }
    return result


def measure_pot(directory: str, limit: int) -> dict:
    names = sorted(os.listdir(directory))[:limit]
    raws = []
    for name in names:
        full = os.path.join(directory, name)
        if not os.path.isfile(full):
            continue
        with open(full, "rb") as fh:
            raws.append((name, fh.read(), "phishing"))
    items = items_for(raws)
    campaigns = campaign.cluster(items)
    result = summarise(items, campaigns)
    result["source"] = os.path.relpath(directory, ROOT)
    result["files_available"] = len(os.listdir(directory))
    result["sampled"] = f"first {len(items)} files in sorted order"
    return result


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--pack", default=GATE_PACK)
    parser.add_argument("--phishing-pot", default=DEFAULT_POT)
    parser.add_argument("--phishing-pot-limit", type=int, default=6000)
    parser.add_argument("--out", default="eval/results/campaigns.json")
    args = parser.parse_args()

    started = time.time()
    out = {"gate_pack": measure_pack(args.pack)}
    print(f"gate pack: {out['gate_pack']['campaigns']} campaigns over "
          f"{out['gate_pack']['messages']} messages, "
          f"{out['gate_pack']['share_in_multi_message_campaigns'] * 100:.1f}% in a wave")

    if os.path.isdir(args.phishing_pot):
        out["phishing_pot"] = measure_pot(args.phishing_pot, args.phishing_pot_limit)
        pot = out["phishing_pot"]
        print(f"phishing_pot: {pot['campaigns']} campaigns over {pot['messages']} messages, "
              f"{pot['share_in_multi_message_campaigns'] * 100:.1f}% in a wave, "
              f"largest {pot['largest']}")
    else:
        out["phishing_pot"] = None
        print(f"phishing_pot: not present at {args.phishing_pot}, skipped")

    out["note"] = (
        "Grouping is computed from each message's own evidence (HTML kit fingerprint, "
        "attachment hash, URL path template, subject stem plus sender domain). "
        "Campaigns holding both phishing and ham are counted as over-merges."
    )
    out["seconds"] = round(time.time() - started, 1)
    os.makedirs(os.path.dirname(args.out), exist_ok=True)
    with open(args.out, "w", encoding="utf-8") as fh:
        json.dump(out, fh, indent=2, sort_keys=True)
        fh.write("\n")
    print(f"wrote {args.out} in {out['seconds']}s")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
