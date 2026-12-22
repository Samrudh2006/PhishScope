"""Pack the downloaded corpora into flat files for fast, reproducible scoring.

The corpora arrive as ~21k small files plus five mbox archives; reading them
file-by-file is slow on shared storage and not reproducible once the upstream
files change. The packer writes one length-prefixed binary per source plus a
JSON index, so scoring becomes a single sequential read.

Usage:
    python3 scripts/pack_corpus.py --data-dir data/raw --out data/pack
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import struct
import sys
from concurrent.futures import ThreadPoolExecutor

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from phishscope.corpus import (DEFAULT_SOURCES, _dedupe_key, _group_key, _identity,
                               _iter_dir, _iter_mbox, _split_for)

MAX_MESSAGE_BYTES = 200_000
READ_THREADS = 12
CHUNK = 400


def _read(path: str) -> bytes:
    with open(path, "rb") as fh:
        return fh.read()


def _chunks(items, size):
    for i in range(0, len(items), size):
        yield items[i:i + size]


def pack_source(source: dict, data_dir: str, out_dir: str, seen: set[str]) -> dict:
    path = os.path.join(data_dir, source["rel"])
    name = source["name"]
    if not os.path.exists(path):
        return {"name": name, "missing": True, "seen": 0, "kept": 0, "duplicates": 0}

    pack_path = os.path.join(out_dir, f"{name}.pack")
    index_path = os.path.join(out_dir, f"{name}.index.json")
    stats = {"name": name, "missing": False, "seen": 0, "kept": 0, "duplicates": 0,
             "truncated": 0, "bytes": 0, "max_files": source.get("max_files")}
    index: list[dict] = []
    offset = 0

    def consume(item_id: str, raw: bytes, pack) -> None:
        nonlocal offset
        stats["seen"] += 1
        key = _dedupe_key(raw)
        if key in seen:
            stats["duplicates"] += 1
            return
        seen.add(key)
        if len(raw) > MAX_MESSAGE_BYTES:
            raw = raw[:MAX_MESSAGE_BYTES]
            stats["truncated"] += 1
        addr, domain, subject = _identity(raw)
        group = _group_key(domain, subject)
        index.append({
            "id": f"{name}:{item_id}",
            "source": name,
            "label": source["label"],
            "offset": offset,
            "length": len(raw),
            "from_address": addr,
            "from_domain": domain,
            "subject": subject[:160],
            "group": group,
            "split": _split_for(group),
            "sha256": hashlib.sha256(raw).hexdigest(),
        })
        pack.write(struct.pack("<I", len(raw)))
        pack.write(raw)
        offset += 4 + len(raw)
        stats["kept"] += 1
        stats["bytes"] += len(raw)

    with open(pack_path, "wb") as pack:
        if source["kind"] == "mbox":
            for item_id, raw in _iter_mbox(path):
                if source.get("max_files") and stats["kept"] >= source["max_files"]:
                    break
                consume(item_id, raw, pack)
        else:
            paths = [p for _name, p in _iter_dir(path)]
            if source.get("max_files"):
                paths = paths[: source["max_files"]]
            with ThreadPoolExecutor(max_workers=READ_THREADS) as pool:
                for chunk in _chunks(paths, CHUNK):
                    for item_path, raw in zip(chunk, pool.map(_read, chunk)):
                        if source.get("max_files") and stats["kept"] >= source["max_files"]:
                            break
                        consume(os.path.basename(item_path), raw, pack)

    with open(index_path, "w", encoding="utf-8") as fh:
        json.dump(index, fh)
    return stats


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--data-dir", default="data/raw")
    parser.add_argument("--out", default="data/pack")
    parser.add_argument("--only", nargs="*", help="limit to these source names")
    parser.add_argument("--force", action="store_true", help="repack sources that already exist")
    args = parser.parse_args()

    os.makedirs(args.out, exist_ok=True)
    summary_path = os.path.join(args.out, "summary.json")
    summary = {}
    if os.path.exists(summary_path):
        with open(summary_path, "r", encoding="utf-8") as fh:
            summary = json.load(fh)

    seen: set[str] = set()
    for name in summary:
        index_path = os.path.join(args.out, f"{name}.index.json")
        if os.path.exists(index_path):
            with open(index_path, "r", encoding="utf-8") as fh:
                for record in json.load(fh):
                    seen.add(record["sha256"])

    for source in DEFAULT_SOURCES:
        name = source["name"]
        if args.only and name not in args.only:
            continue
        if not args.force and name in summary and not summary[name].get("missing"):
            continue
        stats = pack_source(source, args.data_dir, args.out, seen)
        summary[name] = stats
        print(json.dumps(stats), flush=True)
        with open(summary_path, "w", encoding="utf-8") as fh:
            json.dump(summary, fh, indent=1)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
