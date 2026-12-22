"""Score every packed corpus message and write the results as JSONL.

Reads ``data/pack/<source>.pack`` sequentially (one open per source) and
appends one result row per message to the cache file, so an interrupted run
resumes where it stopped.

Resume is keyed by message id *and* engine fingerprint, never by row count: a
count assumes the cache is a prefix of the current pack order, which stops being
true the moment a source is re-packed, added, or run with ``--only``. Every row
records the engine that produced it, so an engine change invalidates the old
rows instead of mixing two scoring generations in one file.

Usage:
    python3 scripts/score_pack.py --pack data/pack --cache eval/results/scores.jsonl
"""

from __future__ import annotations

import argparse
import json
import os
import struct
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from phishscope.analyzer import analyze_bytes
from phishscope.evaluate import ENGINE, fresh_ids


def iter_pack(pack_path: str, index: list[dict]):
    with open(pack_path, "rb") as fh:
        for record in index:
            fh.seek(record["offset"])
            header = fh.read(4)
            if len(header) < 4:
                continue
            (length,) = struct.unpack("<I", header)
            yield record, fh.read(length)


def score_row(record: dict, raw: bytes) -> dict:
    try:
        analysis = analyze_bytes(raw, source=record["id"])
    except Exception as exc:  # a single bad message must not stop the run
        return {
            "id": record["id"], "engine": ENGINE, "source": record["source"], "label": record["label"],
            "split": record["split"], "score": 0, "verdict": "error",
            "from_domain": record.get("from_domain", ""), "subject": (record.get("subject") or "")[:140],
            "codes": ["engine_error"], "top": [f"engine error: {type(exc).__name__}"],
            "auth": {"spf": None, "dmarc": None, "dkim": None},
            "n_urls": 0, "n_attachments": 0, "elapsed_ms": 0,
        }
    return {
        "id": record["id"],
        "engine": ENGINE,
        "source": record["source"],
        "label": record["label"],
        "split": record["split"],
        "score": analysis.score,
        "verdict": analysis.verdict,
        "from_domain": record.get("from_domain", ""),
        "subject": (record.get("subject") or analysis.parsed.subject or "")[:140],
        "codes": [f.code for f in analysis.findings],
        "features": {f.code: f.points for f in analysis.findings},
        "top": [f.note for f in analysis.findings[:3]],
        "auth": {
            "spf": analysis.auth.spf.result if analysis.auth.spf else None,
            "dmarc": analysis.auth.dmarc.result if analysis.auth.dmarc else None,
            "dkim": "pass" if any(d.passed for d in analysis.auth.dkim) else ("fail" if analysis.auth.dkim else None),
        },
        "n_urls": len(analysis.urls),
        "n_attachments": len(analysis.attachments),
        "elapsed_ms": round(analysis.elapsed_ms, 2),
    }


def compact(cache_path: str) -> tuple[int, int]:
    """Rewrite the cache with one current-engine row per id.

    Appending is what makes an interrupted run cheap, but the file then holds
    rows from older engines and earlier passes. Readers dedupe, and this keeps
    the file honest as well so a row count means something again.
    """
    if not os.path.exists(cache_path):
        return 0, 0
    rows: dict[str, dict] = {}
    total = 0
    with open(cache_path, "r", encoding="utf-8") as fh:
        for line in fh:
            line = line.strip()
            if not line:
                continue
            total += 1
            row = json.loads(line)
            if row.get("engine") == ENGINE:
                rows[row["id"]] = row
    if total == len(rows):
        return total, total
    tmp = f"{cache_path}.tmp"
    with open(tmp, "w", encoding="utf-8") as fh:
        for row in rows.values():
            fh.write(json.dumps(row) + "\n")
    os.replace(tmp, cache_path)
    return total, len(rows)


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--pack", default="data/pack")
    parser.add_argument("--cache", default="eval/results/scores.jsonl")
    parser.add_argument("--limit", type=int, default=None)
    parser.add_argument("--only", nargs="*")
    parser.add_argument("--no-compact", action="store_true")
    args = parser.parse_args()

    done = fresh_ids(args.cache)

    summary_path = os.path.join(args.pack, "summary.json")
    with open(summary_path, "r", encoding="utf-8") as fh:
        summary = json.load(fh)
    order = [name for name in summary if not summary[name].get("missing")]
    if args.only:
        order = [name for name in order if name in args.only]

    os.makedirs(os.path.dirname(args.cache) or ".", exist_ok=True)
    written = 0
    seen = 0
    started = time.time()
    with open(args.cache, "a", encoding="utf-8") as out:
        for name in order:
            index_path = os.path.join(args.pack, f"{name}.index.json")
            if not os.path.exists(index_path):
                continue
            with open(index_path, "r", encoding="utf-8") as fh:
                index = json.load(fh)
            for record, raw in iter_pack(os.path.join(args.pack, f"{name}.pack"), index):
                if record["id"] in done:
                    seen += 1
                    continue
                if args.limit is not None and written >= args.limit:
                    break
                out.write(json.dumps(score_row(record, raw)) + "\n")
                written += 1
                seen += 1
            if args.limit is not None and written >= args.limit:
                break
            out.flush()
            print(f"{name}: scored, total written this run {written}", flush=True)

    elapsed = time.time() - started
    rate = written / elapsed if elapsed else 0
    print(f"wrote {written} rows in {elapsed:.1f}s ({rate:.1f}/s); cache now {len(done) + written} "
          f"rows for engine {ENGINE}")
    if not args.no_compact:
        before, after = compact(args.cache)
        if before != after:
            print(f"compacted cache: {before} lines -> {after} rows for engine {ENGINE}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
