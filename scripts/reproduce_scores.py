#!/usr/bin/env python3
"""Score a sample of the packed corpus and compare it with the committed predictions.

The repository publishes 5,112 held-out predictions in eval/results/predictions_test.csv. Anyone
with the packed corpus can check them rather than trust them: this scores a deterministic sample
straight from data/pack and reports how many agree with the committed file, naming every message
that does not.

It is a tool, not a guard. The pack is not in the repository - it is built from the corpora by
scripts/pack_corpus.py, and the licences do not allow committing it - so this cannot run in CI,
and a check that skips in CI is a check that reports coverage it does not have.

    python3 scripts/reproduce_scores.py                 # 200 messages, the default
    python3 scripts/reproduce_scores.py --sample 2000   # more, at about 170 messages a second

Exit codes: 0 the sample agrees, 1 a message disagrees, 3 there is no pack to score.
"""

from __future__ import annotations

import argparse
import csv
import json
import os
import random
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "scripts"))

from phishscope.analyzer import analyze_bytes  # noqa: E402
from score_pack import iter_pack  # noqa: E402  - the reader that produced the cache

PACK = os.path.join(ROOT, "data", "pack")
PREDICTIONS = os.path.join(ROOT, "eval", "results", "predictions_test.csv")
SEED = 20261231


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--sample", type=int, default=200)
    args = parser.parse_args(argv)

    if not os.path.isdir(PACK):
        print("unverified: no data/pack in this checkout, so there is nothing to score. Build it "
              "with scripts/pack_corpus.py (see docs/DATASET.md).")
        return 3
    with open(PREDICTIONS, encoding="utf-8") as handle:
        committed = {row["id"]: int(row["score"]) for row in csv.DictReader(handle)}

    ids = sorted(committed)
    random.Random(SEED).shuffle(ids)
    sample = set(ids[:max(1, args.sample)])
    total = len(sample)

    checked = 0
    disagreements = []
    missing = []
    # The pack is read the way the cache was written: the same index, the same record framing.
    for name in sorted(n[:-len(".index.json")] for n in os.listdir(PACK)
                       if n.endswith(".index.json")):
        if not sample:
            break
        with open(os.path.join(PACK, name + ".index.json"), encoding="utf-8") as handle:
            index = json.load(handle)
        for record, raw in iter_pack(os.path.join(PACK, name + ".pack"), index):
            if record["id"] not in sample:
                continue
            sample.discard(record["id"])
            checked += 1
            score = analyze_bytes(raw, source=record["id"]).score
            if score != committed[record["id"]]:
                disagreements.append((record["id"], committed[record["id"]], score))
    missing = sorted(sample)

    if not checked:
        print("FAIL none of the %d sampled message(s) could be read from the pack: the ids in the "
              "committed predictions are not in this pack" % len(sample))
        return 1
    for message_id, was, now in disagreements[:10]:
        print("FAIL %s is %d in predictions_test.csv and %d when scored now" % (message_id, was, now))
    if disagreements:
        print("%d of %d sampled message(s) disagree with the committed predictions"
              % (len(disagreements), checked))
        return 1
    print("%d of %d sampled message(s) score exactly as committed (seed %d, %d unreadable)"
          % (checked, total, SEED, len(missing)))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
