"""Score a slice the corpus cap left out, at the line the tool actually ships.

The page used to report this table measured at 46.5, before the model was refit,
with the inputs built by hand: no script picked the 200 files, so nobody could
re-run it and check. This script does the picking, records what it picked, and
scores both slices through the shipped engine with the shipped weights.

    packed slice    the first 6,000 phishing_pot messages in the committed pack,
                    which is what the product was scored on, sampled to 200
    excluded slice  paths beyond the 6,000-file cap in the upstream repository
                    at a pinned commit, sampled to 200, and dropped if their
                    sha256 matches a message already in the pack (so "left out"
                    means left out, not re-drawn)
    benign          every message in the modern ham set the project built
                    (data/raw/modern_ham, Apache public list archives)

Sampling is deterministic: sorted inputs, one fixed seed, one rng.sample call per
slice. The manifest records the upstream commit, the selection rule, and the
sha256 of every scored message, so the same inputs can be rebuilt or audited.

    python3 scripts/slice_transfer.py --pack data/pack --ham data/raw/modern_ham \
        --out eval/results/slice_transfer.json

Nothing here changes the engine, a weight or a threshold.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import random
import statistics
import sys
import struct
import urllib.request
from concurrent.futures import ThreadPoolExecutor

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from phishscope.analyzer import analyze_bytes
from phishscope.scoring import VERDICT_MALICIOUS, VERDICT_SUSPICIOUS, load_model

REPO = "rf-peixoto/phishing_pot"
REF = "9b76669a065abbc451f938baa56d541e7ff81a08"  # pinned: the tail is defined at this commit
CAP = 6000
PER_SLICE = 200
SEED = 20261224
RAW = "https://raw.githubusercontent.com/{repo}/{ref}/{path}"

MODEL = load_model()
THRESHOLDS = dict(MODEL.get("thresholds", {})) if MODEL else {}
MALICIOUS = float(THRESHOLDS.get("malicious", VERDICT_MALICIOUS))
SUSPICIOUS = float(THRESHOLDS.get("suspicious", VERDICT_SUSPICIOUS))


def read_pack(pack_path: str, index: list[dict], wanted: set[int]) -> dict:
    """Read only the records a sample asks for: one seek per record, no full scan."""
    out = {}
    with open(pack_path, "rb") as fh:
        for position in wanted:
            record = index[position]
            fh.seek(record["offset"])
            header = fh.read(4)
            if len(header) < 4:
                continue
            (length,) = struct.unpack("<I", header)
            out[position] = fh.read(length)
    return out


def sha(raw: bytes) -> str:
    return hashlib.sha256(raw).hexdigest()


def score(raw: bytes, name: str) -> dict:
    try:
        analysis = analyze_bytes(raw, source=name)
    except Exception as exc:  # noqa: BLE001 - a crash is a result, not a stop
        return {"name": name, "error": type(exc).__name__, "sha256": sha(raw)}
    return {"name": name, "score": analysis.score, "sha256": sha(raw),
            "codes": [f.code for f in analysis.findings if f.points > 0]}


def block(rows: list[dict], benign: list[dict], line: float) -> dict:
    p = [r["score"] for r in rows if "score" in r]
    b = [r["score"] for r in benign if "score" in r]
    flagged = sum(1 for s in p if s >= line)
    fp = sum(1 for s in b if s >= line)
    return {
        "line": line,
        "phishing_n": len(p),
        "flagged": flagged,
        "recall": round(flagged / len(p), 4) if p else None,
        "missed": len(p) - flagged,
        "benign_n": len(b),
        "benign_flagged": fp,
        "benign_fpr": round(fp / len(b), 4) if b else None,
        "median_phishing_score": statistics.median(p) if p else None,
        "median_benign_score": statistics.median(b) if b else None,
    }


def fetch(path: str) -> tuple[str, bytes]:
    url = RAW.format(repo=REPO, ref=REF, path=path)
    with urllib.request.urlopen(url, timeout=60) as response:
        return path, response.read()


def tree_paths() -> list[str]:
    url = f"https://api.github.com/repos/{REPO}/git/trees/{REF}?recursive=1"
    with urllib.request.urlopen(url, timeout=60) as response:
        payload = json.load(response)
    if payload.get("truncated"):
        raise SystemExit("tree listing was truncated; the tail would be incomplete")
    return sorted(t["path"] for t in payload["tree"]
                  if t["type"] == "blob" and t["path"].endswith(".eml"))


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--pack", default="data/pack")
    parser.add_argument("--ham", default="data/raw/modern_ham")
    parser.add_argument("--out", default="eval/results/slice_transfer.json")
    parser.add_argument("--per-slice", type=int, default=PER_SLICE)
    args = parser.parse_args()

    # The packed slice: what the product scored, sampled from the pack itself.
    with open(os.path.join(args.pack, "phishing_pot.index.json"), encoding="utf-8") as fh:
        records = json.load(fh)
    packed_all = records[:CAP]
    pack_path = os.path.join(args.pack, "phishing_pot.pack")
    packed_hashes = {sha(raw) for raw in read_pack(pack_path, packed_all, set(range(len(packed_all)))).values()}
    rng = random.Random(SEED)
    picked = sorted(rng.sample(range(len(packed_all)), min(args.per_slice, len(packed_all))))
    packed_rows = []
    for position, raw in sorted(read_pack(pack_path, packed_all, set(picked)).items()):
        packed_rows.append(score(raw, packed_all[position].get("id") or f"pack-{position}"))
    print(f"packed slice: {len(packed_rows)} scored from {len(packed_all)} packed messages")

    # The excluded slice: paths past the cap at the pinned commit, minus anything
    # whose bytes are already in the pack.
    paths = tree_paths()
    tail = paths[CAP:]
    print(f"upstream at {REF[:8]}: {len(paths)} messages, tail past the cap {len(tail)}")
    rng = random.Random(SEED)
    sample = sorted(rng.sample(range(len(tail)), min(args.per_slice, len(tail))))
    wanted = [tail[i] for i in sample]
    downloaded: list[tuple[str, bytes]] = []
    with ThreadPoolExecutor(max_workers=8) as pool:
        for path, raw in pool.map(fetch, wanted):
            downloaded.append((path, raw))
    excluded_rows = []
    duplicates = 0
    for path, raw in downloaded:
        if sha(raw) in packed_hashes:
            duplicates += 1
            continue
        excluded_rows.append(score(raw, os.path.basename(path)))
    print(f"excluded slice: {len(excluded_rows)} scored, {duplicates} dropped as already packed")

    # The benign side: the modern ham set this project built.
    benign_rows = []
    for name in sorted(os.listdir(args.ham)):
        if not name.endswith(".eml"):
            continue
        with open(os.path.join(args.ham, name), "rb") as fh:
            benign_rows.append(score(fh.read(), name))
    print(f"benign: {len(benign_rows)} scored from {args.ham}")

    result = {
        "generated_by": "scripts/slice_transfer.py",
        "upstream": {"repo": REPO, "ref": REF, "cap": CAP,
                     "rule": "paths sorted, first cap messages are the packed slice, "
                             "the rest are the tail; one rng.sample per slice"},
        "seed": SEED,
        "thresholds": {"malicious": MALICIOUS, "suspicious": SUSPICIOUS,
                       "source": "phishscope/weights.json"},
        "packed_slice": {"at_line": block(packed_rows, benign_rows, MALICIOUS),
                         "at_no_model_constant": block(packed_rows, benign_rows, float(VERDICT_MALICIOUS)),
                         "messages": [{k: r[k] for k in ("name", "score", "sha256") if k in r}
                                      for r in packed_rows]},
        "excluded_slice": {"at_line": block(excluded_rows, benign_rows, MALICIOUS),
                           "at_no_model_constant": block(excluded_rows, benign_rows, float(VERDICT_MALICIOUS)),
                           "duplicates_dropped": duplicates,
                           "messages": [{k: r[k] for k in ("name", "score", "sha256") if k in r}
                                        for r in excluded_rows]},
        "benign": {"n": len(benign_rows), "source": args.ham,
                   "false_positives_at_line": [r for r in benign_rows
                                               if r.get("score", 0) >= MALICIOUS],
                   "messages": [{k: r[k] for k in ("name", "score", "sha256") if k in r}
                                for r in benign_rows]},
    }
    with open(args.out, "w", encoding="utf-8") as fh:
        json.dump(result, fh, indent=1, sort_keys=True)
        fh.write("\n")

    for label in ("packed_slice", "excluded_slice"):
        row = result[label]["at_line"]
        print(f"  {label}: recall {row['recall']} ({row['flagged']}/{row['phishing_n']}), "
              f"benign flagged {row['benign_flagged']}/{row['benign_n']}")
    print(f"wrote {args.out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
