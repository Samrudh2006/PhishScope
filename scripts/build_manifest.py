"""Write eval/corpus_manifest.json from the packed corpus indexes.

The manifest is the citation target: it says, per message, which source it came
from, its label, its split and its SHA-256. It is assembled from the pack index
files rather than by re-reading every raw file, so it is cheap and it cannot
disagree with the packs that produced the published numbers.

Usage:
    python3 scripts/build_manifest.py [--pack data/pack] [--out eval/corpus_manifest.json]
"""

from __future__ import annotations

import argparse
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from phishscope.corpus import DEFAULT_SOURCES


def main(argv=None) -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--pack", default="data/pack")
    parser.add_argument("--out", default="eval/corpus_manifest.json")
    args = parser.parse_args(argv)

    with open(os.path.join(args.pack, "summary.json"), "r", encoding="utf-8") as fh:
        summary = json.load(fh)

    records: list[dict] = []
    sources: dict[str, dict] = {}
    for source in DEFAULT_SOURCES:
        name = source["name"]
        index_path = os.path.join(args.pack, f"{name}.index.json")
        if not os.path.exists(index_path):
            sources[name] = {"present": False, "rel": source["rel"]}
            continue
        with open(index_path, "r", encoding="utf-8") as fh:
            index = json.load(fh)
        counts = {"total": 0, "dev": 0, "test": 0, "phishing": 0, "ham": 0, "spam": 0}
        for record in index:
            counts["total"] += 1
            counts[record.get("split", "test")] = counts.get(record.get("split", "test"), 0) + 1
            label = record.get("label", "")
            if label in counts:
                counts[label] += 1
            records.append({
                "id": record["id"],
                "source": name,
                "label": label,
                "split": record.get("split", ""),
                "sha256": record.get("sha256", ""),
                "from_domain": record.get("from_domain", ""),
                "group": record.get("group", ""),
            })
        stats = summary.get(name, {})
        sources[name] = {
            "present": True,
            "rel": source["rel"],
            "kind": source["kind"],
            "duplicates_dropped": stats.get("duplicates", 0),
            "truncated": stats.get("truncated", 0),
            **counts,
        }

    manifest = {
        "generated_by": "scripts/build_manifest.py",
        "note": ("One row per de-duplicated message that the published numbers are computed on. "
                 "Rows come from data/pack/*.index.json, the same indexes the scorer reads."),
        "totals": {
            "messages": len(records),
            "dev": sum(1 for r in records if r["split"] == "dev"),
            "test": sum(1 for r in records if r["split"] == "test"),
            "phishing": sum(1 for r in records if r["label"] == "phishing"),
            "ham": sum(1 for r in records if r["label"] == "ham"),
            "spam": sum(1 for r in records if r["label"] == "spam"),
        },
        "sources": sources,
        "messages": records,
    }
    os.makedirs(os.path.dirname(args.out) or ".", exist_ok=True)
    with open(args.out, "w", encoding="utf-8") as fh:
        json.dump(manifest, fh, indent=1, sort_keys=True)
        fh.write("\n")
    print(f"wrote {args.out}: {manifest['totals']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
