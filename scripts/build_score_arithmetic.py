#!/usr/bin/env python3
"""Publish how the evidence contributions become the 0-100 score, derived from the engine.

The console prints the evidence list, and under a verdict of 100 the contributions read 17.49.
Nothing on the page said how one becomes the other, so the reader had no way to tell whether 100
was a score, a maximum or a percentage - and the honest answer, that the scale is linear over a
clamped logit so 100 means "at or above the top", lived only in phishscope/scoring.py.

The numbers here are not typed. Every one of them is obtained by calling the engine's own
functions: the span and the three anchor scores come from score_from_logit, the ceilings from
evidence_ceiling and finalize_score with the inputs that trigger each branch, and the thresholds
from the fitted weights file. A change to the model therefore moves this record, and
scripts/check_score_arithmetic.py refuses a record that disagrees with the engine or with the
capture the page serves.

What it describes: the fitted path, which is the one the console runs - the engine it loads ships
phishscope/weights.json. The hand-weights fallback maps a capped point total through
100*(1-exp(-raw/52)) instead, and the page renders no arithmetic line at all when score_detail
says the model is not the fitted one, rather than describing the wrong bridge.

    python3 scripts/build_score_arithmetic.py --write
    python3 scripts/build_score_arithmetic.py --check
"""

from __future__ import annotations

import json
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
OUT = os.path.join(ROOT, "docs", "data", "score_scale.json")


def payload() -> dict:
    sys.path.insert(0, ROOT)
    from phishscope import scoring
    from phishscope.analyzer import __version__ as engine_version

    model = scoring.load_model()
    if not model:
        raise SystemExit("phishscope/weights.json is missing: the fitted path is the one the "
                         "console runs, so there is no bridge to describe")
    span = scoring.LOGIT_SPAN
    Finding = scoring.Finding
    thresholds = model.get("thresholds", {})
    return {
        "what": "how the per-finding contributions become the 0-100 score the console prints. "
                "Rendered from phishscope/scoring.py by scripts/build_score_arithmetic.py; do not "
                "edit by hand.",
        "model": "fitted",
        "engine_version": engine_version,
        "model_digest": scoring.model_digest(),
        "logit_span": span,
        # The scale's three anchor points, asked of the function rather than restated: if the map
        # stops being linear these stop being 0/50/100 and every sentence built from them moves.
        "anchors": {
            "at_minus_span": scoring.score_from_logit(-span),
            "at_zero": scoring.score_from_logit(0.0),
            "at_plus_span": scoring.score_from_logit(span),
        },
        "map": "score = round(100 * (clamp(raw, -span, +span) + span) / (2 * span))",
        "thresholds": {
            "malicious": thresholds.get("malicious", scoring.VERDICT_MALICIOUS),
            "suspicious": thresholds.get("suspicious", scoring.VERDICT_SUSPICIOUS),
        },
        # Each ceiling is obtained by asking the function that applies it, with the input that
        # triggers its branch: no findings at all, a finding that is only the absence of a body,
        # and bulk marketing with nothing anchoring it.
        "ceilings": {
            "no_substantive_evidence": scoring.evidence_ceiling([], model),
            "only_no_evidence_codes": scoring.evidence_ceiling(
                [Finding("empty_body", "", 1, "content")], model),
            "bulk_marketing_no_anchor": scoring.finalize_score({"bulk_marketing"}, 999.0, model),
        },
        "anchor_codes": sorted(scoring.ANCHOR_CODES),
        "no_evidence_codes": sorted(scoring.NO_EVIDENCE_CODES),
        "provenance": "phishscope/scoring.py: LOGIT_SPAN, score_from_logit, finalize_score, "
                      "evidence_ceiling, ANCHOR_CODES, NO_EVIDENCE_CODES; thresholds from "
                      "phishscope/weights.json",
        "not_covered": "the hand-weights fallback, which maps a capped point total through "
                       "100*(1-exp(-raw/52)); the console renders no arithmetic line when the "
                       "analysis says its model is not the fitted one",
    }


def main(argv=None) -> int:
    args = set(argv if argv is not None else sys.argv[1:])
    text = json.dumps(payload(), indent=1, ensure_ascii=False) + "\n"
    if "--write" in args:
        os.makedirs(os.path.dirname(OUT), exist_ok=True)
        with open(OUT, "w", encoding="utf-8") as fh:
            fh.write(text)
        print("wrote %s (%d anchor codes, %d no-evidence codes)"
              % (os.path.relpath(OUT, ROOT), len(payload()["anchor_codes"]),
                 len(payload()["no_evidence_codes"])))
        return 0
    if "--check" in args:
        if not os.path.exists(OUT):
            print("PROBLEM docs/data/score_scale.json is missing, so the console cannot say how "
                  "the contributions become the score. Run scripts/build_score_arithmetic.py "
                  "--write to render it from phishscope/scoring.py")
            return 1
        committed = open(OUT, encoding="utf-8").read()
        if committed != text:
            print("PROBLEM docs/data/score_scale.json does not match the bridge in "
                  "phishscope/scoring.py: the model or the scale changed and the page's copy did "
                  "not, so the console would explain the score with the previous model's numbers. "
                  "Run scripts/build_score_arithmetic.py --write")
            return 1
        print("ok  docs/data/score_scale.json matches phishscope/scoring.py: span %s, anchors "
              "%s/%s/%s, ceilings %s/%s/%s"
              % (payload()["logit_span"], payload()["anchors"]["at_minus_span"],
                 payload()["anchors"]["at_zero"], payload()["anchors"]["at_plus_span"],
                 payload()["ceilings"]["no_substantive_evidence"],
                 payload()["ceilings"]["only_no_evidence_codes"],
                 payload()["ceilings"]["bulk_marketing_no_anchor"]))
        return 0
    print(text)
    return 0


if __name__ == "__main__":
    sys.exit(main())
