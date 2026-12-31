"""Fails when the committed predictions are not what the shipped engine produces.

The published recall was 0.9173 for a day while the engine called the same messages
0.9150. Nothing failed, because every guard compared the metrics to the predictions
and the predictions to the cache, and the break was upstream of both: the report
re-derived a score from cached features through ``evaluate.apply_model``, which does
not apply ``scoring.evidence_ceiling``, so the published table described a scoring
path the product never runs. A stranger re-running the engine got a different number
and no explanation.

Two checks, both cheap:

  cache        every id in predictions_test.csv carries the score the cache recorded
               for it (the cache is what the engine produced)
  fresh        a deterministic sample is re-scored from the packed bytes through
               analyze_bytes and must match exactly, which catches the engine and the
               cache drifting apart as well

When a message disagrees the check names it, both scores, and the evidence codes that
differ, so the rule behind the move is visible without re-running anything.

The fresh pass needs data/pack, which is not committed. Without it the check says so
and still runs the cache comparison.

    python3 scripts/check_predictions_match_engine.py
"""

from __future__ import annotations

import csv
import json
import os
import struct
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from phishscope.analyzer import analyze_bytes  # noqa: E402
from phishscope.evaluate import flag_threshold  # noqa: E402
from phishscope.scoring import load_model  # noqa: E402

PREDICTIONS = os.path.join(ROOT, "eval", "results", "predictions_test.csv")
CACHE = os.path.join(ROOT, "eval", "results", "scores.jsonl")
PACK = os.path.join(ROOT, "data", "pack")
SAMPLE_EVERY = 8  # deterministic, not random: the same rows every run


def iter_pack(pack_path: str, index: list[dict]):
    with open(pack_path, "rb") as fh:
        for record in index:
            fh.seek(record["offset"])
            header = fh.read(4)
            if len(header) < 4:
                continue
            (length,) = struct.unpack("<I", header)
            yield record, fh.read(length)


def load_raw(ids: set) -> dict:
    out = {}
    for name in sorted(os.listdir(PACK)):
        if not name.endswith(".index.json"):
            continue
        source = name[: -len(".index.json")]
        with open(os.path.join(PACK, name), encoding="utf-8") as fh:
            index = json.load(fh)
        for record, raw in iter_pack(os.path.join(PACK, f"{source}.pack"), index):
            if record["id"] in ids:
                out[record["id"]] = raw
    return out


def score_of(value):
    """A committed score, as a number, or None when the cell is not one.

    int() on the raw cell raised on "101.0" and on anything else a rebuild might write, and a
    traceback exits non-zero exactly like a rejection - so a case that crashed would have counted
    as a case that proved the guard. A cell that is not a number is a finding to report, not a
    reason to stop.
    """
    try:
        return int(float(str(value).strip()))
    except (TypeError, ValueError):
        return None


def main() -> int:
    model = load_model()
    threshold = flag_threshold((model or {}).get("thresholds", {}))

    with open(PREDICTIONS, newline="", encoding="utf-8") as fh:
        predictions = list(csv.DictReader(fh))
    cache = {}
    if os.path.exists(CACHE):
        with open(CACHE, encoding="utf-8") as fh:
            for line in fh:
                row = json.loads(line)
                cache[row["id"]] = row

    problems = []
    cache_checked = 0
    for row in predictions:
        cached = cache.get(row["id"])
        if cached is None:
            continue
        cache_checked += 1
        committed_score = score_of(row["score"])
        cached_score = score_of(cached["score"])
        if committed_score is None:
            problems.append("cache: %s has %r in predictions_test.csv, which is not a score"
                            % (row["id"], row["score"]))
            continue
        if cached_score is None:
            problems.append("cache: %s has %r recorded, which is not a score"
                            % (row["id"], cached["score"]))
            continue
        if committed_score != cached_score:
            problems.append(
                "cache: %s says %s in predictions_test.csv, the cache recorded %s (%s)"
                % (row["id"], row["score"], cached["score"], ",".join(cached.get("codes") or [])
                   or "no positive finding"))

    fresh_checked = 0
    fresh_skipped = False
    if os.path.isdir(PACK):
        sample = predictions[::SAMPLE_EVERY]
        raw_by_id = load_raw({row["id"] for row in sample})
        flagged_committed = 0
        flagged_fresh = 0
        for row in sample:
            raw = raw_by_id.get(row["id"])
            if raw is None:
                continue
            analysis = analyze_bytes(raw, source=row["id"])
            fresh_checked += 1
            committed = score_of(row["score"])
            if committed is None:
                problems.append("fresh: %s has %r in predictions_test.csv, which is not a score"
                                % (row["id"], row["score"]))
                continue
            if committed >= threshold:
                flagged_committed += 1
            if analysis.score >= threshold:
                flagged_fresh += 1
            if analysis.score != committed:
                cached_codes = (cache.get(row["id"]) or {}).get("codes") or []
                fresh_codes = [f.code for f in analysis.findings if f.points > 0]
                problems.append(
                    "fresh: %s is %s in predictions_test.csv and %s from the engine; "
                    "codes then %s, now %s"
                    % (row["id"], committed, analysis.score,
                       ",".join(cached_codes) or "none", ",".join(fresh_codes) or "none"))
        if flagged_committed != flagged_fresh:
            problems.append("fresh: %d of %d sampled messages flag in predictions_test.csv, "
                            "%d flag when scored now" % (flagged_committed, fresh_checked, flagged_fresh))
    else:
        # Zero messages re-scored is not a pass: the half of this check that would catch the
        # engine and the cache drifting apart did not run. It skips with the dependency named so
        # the environment decides whether the absence is honest, and the cache comparison below
        # still reports what it did examine.
        fresh_skipped = True
        print("note: data/pack is not present, so the fresh-engine sample did not run")

    print(f"predictions checked against the cache: {cache_checked}, "
          f"re-scored through the engine: {fresh_checked}")
    if problems:
        for item in problems:
            print("  " + item)
        return 1
    print("every committed prediction is the score the shipped engine produces: %d checked "
          "against the cache, %d re-scored through the engine" % (cache_checked, fresh_checked))
    if fresh_skipped:
        print("skip: data/pack  the fresh-engine sample needs the packed corpus, which is not "
              "committed; %d cached predictions were still checked" % cache_checked)
        return 77
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
