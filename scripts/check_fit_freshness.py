#!/usr/bin/env python3
"""Every published number must name the engine and the fit that produced it.

The failure this exists for: the URL-token fix changed which features the engine
emits, the weights were not refit, and the metrics were regenerated from a model
fitted on codes the engine no longer produced. Every guard stayed green, because
each number matched the file it came from - the files themselves described a model
that was no longer on disk. Provenance makes that state visible and this check
makes it red.

Three links, in the order they go stale:

  scores.jsonl  <- engine fingerprint (sources + weights) at the time of scoring
  weights.json  <- features hash recorded by the fit it was learned on
  metrics.json  <- engine fingerprint, features hash and weights digest

    python3 scripts/check_fit_freshness.py
"""

from __future__ import annotations

import json
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from phishscope.evaluate import engine_fingerprint, features_fingerprint  # noqa: E402
from phishscope.scoring import model_digest  # noqa: E402

RESULTS = os.path.join(ROOT, "eval", "results")


def _load(path: str):
    with open(path, encoding="utf-8") as fh:
        return json.load(fh)


def main() -> int:
    engine = engine_fingerprint()
    features = features_fingerprint()
    weights_path = os.path.join(ROOT, "phishscope", "weights.json")
    problems: list[str] = []

    weights = _load(weights_path)
    trained = weights.get("trained_on") or {}
    if trained.get("features_hash") != features:
        problems.append(
            "weights.json was fitted on features %s but the engine now produces %s: refit before "
            "quoting any number (scripts/fit_weights.py)"
            % (trained.get("features_hash") or "unrecorded", features))

    metrics_path = os.path.join(RESULTS, "metrics.json")
    if not os.path.exists(metrics_path):
        problems.append("eval/results/metrics.json is missing: run scripts/report_eval.py")
    else:
        fit = _load(metrics_path).get("fit") or {}
        if not fit:
            problems.append("metrics.json carries no fit provenance: regenerate it with scripts/report_eval.py")
        else:
            if fit.get("engine") != engine:
                problems.append(
                    "metrics.json was produced by engine %s, the tree is %s: regenerate the metrics"
                    % (fit.get("engine"), engine))
            if fit.get("features") != features:
                problems.append(
                    "metrics.json was produced on features %s, the tree is %s" % (fit.get("features"), features))
            if fit.get("weights_digest") != model_digest(weights_path):
                problems.append(
                    "metrics.json describes weights %s, phishscope/weights.json is %s: a refit happened "
                    "without a re-score" % (fit.get("weights_digest"), model_digest(weights_path)))

    cache = os.path.join(RESULTS, "scores.jsonl")
    stale = 0
    total = 0
    if os.path.exists(cache):
        with open(cache, encoding="utf-8") as fh:
            for line in fh:
                line = line.strip()
                if not line:
                    continue
                total += 1
                if (json.loads(line).get("engine") or "") != engine:
                    stale += 1
        if stale:
            problems.append(
                "%d of %d cached score rows were produced by another engine: run scripts/score_pack.py"
                % (stale, total))

    if problems:
        for problem in problems:
            print("FAIL " + problem, file=sys.stderr)
        return 1
    print("ok  %d cached rows, the fit and the metrics all come from engine %s / features %s"
          % (total, engine, features))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
