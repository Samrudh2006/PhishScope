"""Fetch the modern legitimate-mail slice from public Apache list archives.

Why this source: the 2002-2005 SpamAssassin ham is the reason the tool's
false-positive rate on modern mail is the weakest number in the README. A
modern negative slice needs three things at once - real mail, a defensible
right to redistribute it, and reproducibility - and no public corpus of modern
*consumer* mail (receipts, shipping, marketing) has all three. What does is the
Apache Software Foundation's public forum archives: every post to a public ASF
list is, by the ASF's own Public Forum Archive Policy, published by its sender
and made public without conditions, and third parties may copy and share it.

    https://www.apache.org/foundation/public-archives

Copyright in each message stays with its sender; the policy is what makes
redistribution of the archive permissible. The slice is therefore developer and
user mailing-list mail from 2024-2026: release announcements, support threads,
patches, JIRA/GitHub notifications. It is a real modern-mail slice, but it is
not a consumer-mailbox slice, and the README says so.

Every message is fetched through the public mbox API that serves the archive:

    https://lists.apache.org/api/mbox.lua?list=<list>&domain=<domain>&d=YYYY-MM

Sampling is deterministic: fixed list/month grid, fixed seed, fixed per-cell cap.
The manifest written next to the messages records the exact URL, month and
SHA-256 of every message kept, so the slice can be rebuilt byte for byte.

Usage:
    python3 scripts/fetch_modern_ham.py --out data/raw/modern_ham \
        --manifest eval/modern_ham_manifest.json
"""

from __future__ import annotations

import argparse
import email.utils
import hashlib
import json
import os
import random
import re
import sys
import time
import urllib.parse
import urllib.request
from concurrent.futures import ThreadPoolExecutor

SEED = 20260101
PER_CELL_CAP = 20
TOTAL_CAP = 900
MIN_DATE = "2024-01-01"

# (domain, list) pairs. Every one of these is a public ASF list; cells that are
# empty or inactive simply contribute nothing.
LISTS = [
    ("kafka.apache.org", "users"),
    ("kafka.apache.org", "dev"),
    ("httpd.apache.org", "users"),
    ("tomcat.apache.org", "users"),
    ("camel.apache.org", "users"),
    ("spark.apache.org", "user"),
    ("lucene.apache.org", "java-user"),
    ("flink.apache.org", "user"),
    ("hbase.apache.org", "user"),
    ("beam.apache.org", "user"),
    ("cloudstack.apache.org", "users"),
    ("pulsar.apache.org", "users"),
    ("nifi.apache.org", "users"),
]

MONTHS = ["2024-05", "2025-06", "2026-09"]

API = "https://lists.apache.org/api/mbox.lua"


def fetch_mbox(domain: str, list_name: str, month: str, timeout: int = 90) -> bytes:
    query = urllib.parse.urlencode({"list": list_name, "domain": domain, "d": month})
    url = f"{API}?{query}"
    request = urllib.request.Request(url, headers={"User-Agent": "phishscope-corpus/1.0"})
    with urllib.request.urlopen(request, timeout=timeout) as response:
        return response.read()


def split_mbox(data: bytes) -> list[bytes]:
    chunks = re.split(rb"(?m)^From [^\n]*\n", data)
    return [chunk for chunk in chunks[1:] if chunk.strip()]


def header_value(raw: bytes, name: str) -> str:
    head = raw.split(b"\n\n", 1)[0]
    match = re.search(rb"(?mi)^" + name.encode() + rb":[ \t]*(.*(?:\n[ \t].*)*)", head)
    if not match:
        return ""
    return match.group(1).decode("utf-8", "replace").replace("\n", " ").strip()


def message_date(raw: bytes) -> str:
    value = header_value(raw, "date")
    if value:
        try:
            parsed = email.utils.parsedate_to_datetime(value)
            if parsed is not None:
                return parsed.isoformat()
        except (TypeError, ValueError):
            pass
    match = re.search(r"(20\d\d)", value or "")
    return f"{match.group(1)}-01-01T00:00:00" if match else ""


def load_progress(path: str) -> dict:
    if os.path.exists(path):
        with open(path, "r", encoding="utf-8") as fh:
            return json.load(fh)
    return {"cells": {}, "kept": [], "seen": []}


def save_progress(path: str, progress: dict) -> None:
    tmp = f"{path}.tmp"
    with open(tmp, "w", encoding="utf-8") as fh:
        json.dump(progress, fh)
    os.replace(tmp, path)


def write_outputs(out_dir: str, manifest_path: str, progress: dict, per_cell_cap: int,
                  total_cap: int) -> dict:
    kept = sorted(progress["kept"], key=lambda row: (row["date"], row["file"]))
    with open(os.path.join(out_dir, "MANIFEST.jsonl"), "w", encoding="utf-8") as fh:
        for row in kept:
            fh.write(json.dumps(row, sort_keys=True) + "\n")
    dates = [row["date"] for row in kept]
    summary = {
        "slice": "modern_ham",
        "description": "2024-2026 public mailing-list mail from the Apache Software Foundation archives",
        "source": "https://lists.apache.org/ (Apache public list archives)",
        "source_policy": "https://www.apache.org/foundation/public-archives",
        "policy_note": ("ASF Public Forum Archive Policy: communication sent to public ASF forums is "
                        "deemed published by its sender and made public without conditions; third "
                        "parties may copy, store and share it. Copyright remains with each sender."),
        "api": API,
        "seed": SEED,
        "per_cell_cap": per_cell_cap,
        "total_cap": total_cap,
        "min_date": MIN_DATE,
        "count": len(kept),
        "date_range": [dates[0][:10], dates[-1][:10]] if dates else [],
        "lists": sorted({f"{row['domain']}/{row['list']}" for row in kept}),
        "cells": list(progress["cells"].values()),
        "messages": kept,
    }
    os.makedirs(os.path.dirname(manifest_path), exist_ok=True)
    with open(manifest_path, "w", encoding="utf-8") as fh:
        json.dump(summary, fh, indent=1, sort_keys=True)
    return summary


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--out", default="data/raw/modern_ham")
    parser.add_argument("--manifest", default="eval/modern_ham_manifest.json")
    parser.add_argument("--progress", default="eval/modern_ham_progress.json")
    parser.add_argument("--per-cell-cap", type=int, default=PER_CELL_CAP)
    parser.add_argument("--total-cap", type=int, default=TOTAL_CAP)
    args = parser.parse_args()

    os.makedirs(args.out, exist_ok=True)
    progress = load_progress(args.progress)
    seen = set(progress["seen"])
    kept = progress["kept"]
    cells = progress["cells"]

    pending = []
    for domain, list_name in LISTS:
        for month in MONTHS:
            key = f"{domain}/{list_name}/{month}"
            if key in cells or len(kept) >= args.total_cap:
                continue
            pending.append((domain, list_name, month, key))

    def load_cell(item):
        domain, list_name, month, key = item
        try:
            return key, split_mbox(fetch_mbox(domain, list_name, month)), None
        except Exception as exc:  # a dead cell is not a failure of the slice
            return key, [], str(exc)[:120]

    with ThreadPoolExecutor(max_workers=8) as pool:
        loaded = list(pool.map(load_cell, pending))

    for (domain, list_name, month, key), (cell_key, messages, error) in zip(pending, loaded):
        if key in cells:
            continue
        url = f"{API}?" + urllib.parse.urlencode({"list": list_name, "domain": domain, "d": month})
        if error:
            cells[key] = {"key": key, "url": url, "messages": 0, "in_window": 0,
                          "kept": 0, "error": error}
            continue
        fresh = []
        for raw in messages:
            when = message_date(raw)
            if not when or when[:10] < MIN_DATE:
                continue
            digest = hashlib.sha256(raw).hexdigest()
            if digest in seen:
                continue
            fresh.append((digest, when, raw))
        fresh.sort(key=lambda item: item[0])
        cell_rng = random.Random(f"{SEED}:{key}")
        picked = fresh if len(fresh) <= args.per_cell_cap else cell_rng.sample(fresh, args.per_cell_cap)
        picked.sort(key=lambda item: item[1])
        added = 0
        for digest, when, raw in picked:
            if len(kept) >= args.total_cap:
                break
            seen.add(digest)
            name = f"{domain.split('.')[0]}-{list_name}-{month}-{digest[:12]}.eml"
            with open(os.path.join(args.out, name), "wb") as fh:
                fh.write(raw)
            kept.append({
                "file": name,
                "source_url": url,
                "domain": domain,
                "list": list_name,
                "month": month,
                "date": when,
                "from_domain": header_value(raw, "from").split("@")[-1].strip("> ").lower()[:80],
                "bytes": len(raw),
                "sha256": digest,
            })
            added += 1
        cells[key] = {"key": key, "url": url, "messages": len(messages),
                      "in_window": len(fresh), "kept": added}
        progress["seen"] = sorted(seen)
        save_progress(args.progress, progress)

    progress["seen"] = sorted(seen)
    summary = write_outputs(args.out, args.manifest, progress, args.per_cell_cap, args.total_cap)
    done = len(cells)
    print(f"kept {summary['count']} messages from {len(summary['lists'])} lists "
          f"({summary['date_range'][0]} .. {summary['date_range'][1]}); {done} cells done")
    return 0


if __name__ == "__main__":
    sys.exit(main())
