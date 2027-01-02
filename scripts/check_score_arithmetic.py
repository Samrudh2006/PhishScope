#!/usr/bin/env python3
"""The score the console prints is the one the served numbers and the engine's bridge produce.

The page used to show evidence contributions adding up to 17.49 under a verdict of 100 with
nothing in between, and the bridge - a clamped logit mapped linearly onto 0-100, then two
ceilings - lived only in phishscope/scoring.py. docs/data/score_scale.json now carries it,
rendered from the engine by scripts/build_score_arithmetic.py, and docs/app.js prints the
arithmetic from it.

What this checks, and over what:

  * the served record still describes this engine: its span, its three anchor scores and its
    three ceilings are what LOGIT_SPAN, score_from_logit, evidence_ceiling and finalize_score
    return now, and its anchor and no-evidence code lists are the engine's;
  * every row of the served capture reconciles: the intercept plus the stated contributions is
    the stated raw logit, and the engine's own chain applied to that raw and those finding codes
    reproduces the score the page prints. This is the half that reads what the page serves - the
    record can be right about the engine and the capture can still be a different engine's;
  * docs/app.js fetches that record rather than carrying a copy of the numbers.

What it does not cover: whether the sentence the page builds from these numbers is well formed or
in the right place. That is a rendering question and this reads files; the browser check and its
screenshot are recorded in eval/results/console_reasons.json.

    python3 scripts/check_score_arithmetic.py
"""

from __future__ import annotations

import json
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

SCALE = os.path.join(ROOT, "docs", "data", "score_scale.json")
CAPTURE = os.path.join(ROOT, "docs", "data", "replay.json")
SCRIPT = os.path.join(ROOT, "docs", "app.js")
FETCH = "./data/score_scale.json"


def main() -> int:
    for path, what in ((SCALE, "the scale the page prints from"),
                       (CAPTURE, "the capture the queue serves"),
                       (SCRIPT, "the console's renderer")):
        if not os.path.exists(path):
            print("PROBLEM %s is missing: %s has nothing to read"
                  % (os.path.relpath(path, ROOT), what))
            return 1

    from phishscope import scoring

    try:
        scale = json.load(open(SCALE, encoding="utf-8"))
        capture = json.load(open(CAPTURE, encoding="utf-8"))
    except ValueError as exc:
        print("PROBLEM a served file is not valid JSON: %s" % exc)
        return 1

    model = scoring.load_model()
    if not model:
        print("PROBLEM phishscope/weights.json is missing: the fitted bridge the page describes "
              "cannot be checked without it")
        return 1

    problems = []

    # The record against the engine, asked of the same functions the builder asks.
    Finding = scoring.Finding
    span = scoring.LOGIT_SPAN
    expected = {
        "logit_span": span,
        "anchors": {
            "at_minus_span": scoring.score_from_logit(-span),
            "at_zero": scoring.score_from_logit(0.0),
            "at_plus_span": scoring.score_from_logit(span),
        },
        "ceilings": {
            "no_substantive_evidence": scoring.evidence_ceiling([], model),
            "only_no_evidence_codes": scoring.evidence_ceiling(
                [Finding("empty_body", "", 1, "content")], model),
            "bulk_marketing_no_anchor": scoring.finalize_score({"bulk_marketing"}, 999.0, model),
        },
        "anchor_codes": sorted(scoring.ANCHOR_CODES),
        "no_evidence_codes": sorted(scoring.NO_EVIDENCE_CODES),
    }
    for field, value in expected.items():
        if scale.get(field) != value:
            problems.append("docs/data/score_scale.json says %s is %r and phishscope/scoring.py "
                            "gives %r, so the page explains the score with numbers the engine no "
                            "longer produces" % (field, scale.get(field), value))

    # The capture against the engine's own chain.
    items = capture.get("items") or []
    if not items:
        print("PROBLEM docs/data/replay.json carries no items: this check examined nothing, so a "
              "pass would describe the file rather than the scores")
        return 1
    capped = 0
    at_top = 0
    widest = 0.0
    widest_column = 0.0
    for item in items:
        sd = item.get("score_detail") or {}
        where = item.get("capture_id") or "?"
        if "raw_points" not in sd or "intercept" not in sd or "contributions_total" not in sd:
            problems.append("%s stores no score_detail arithmetic to reconcile" % where)
            continue
        z = float(sd["intercept"]) + float(sd["contributions_total"])
        # The record publishes the intercept and the contributions each rounded to three
        # decimals, so their sum can sit up to two half-steps (0.001) from raw_points, which is
        # the same sum before those roundings. That width is measured below and printed, not
        # assumed: a wider gap is a parts-and-whole disagreement the page would show a reader.
        gap = abs(round(z, 3) - round(float(sd["raw_points"]), 3))
        widest = max(widest, gap)
        if gap > 0.0015:
            problems.append("%s states intercept %r plus contributions %r = %r raw, and its own "
                            "raw_points is %r - a gap of %r, wider than the published rounding"
                            % (where, sd["intercept"], sd["contributions_total"], round(z, 3),
                               sd["raw_points"], round(gap, 4)))
        # What a reader gets by adding the column: each row printed to two decimals. The page
        # states that sum when it differs from the total, and this is the width the difference is
        # allowed to reach - half a hundredth per row, because that is what the rounding can move.
        rows = [round(float(f.get("contribution") or 0), 2) for f in item.get("findings") or []]
        column = round(sum(rows), 2)
        allowed = len(rows) * 0.005 + 0.0005
        column_gap = abs(column - float(sd["contributions_total"]))
        widest_column = max(widest_column, column_gap)
        if column_gap > allowed:
            problems.append("%s: adding its %d printed row(s) gives %r and its contributions total "
                            "is %r - a gap of %r, wider than the %r the two-decimal rows can "
                            "explain, so a reader who adds the column finds a disagreement the "
                            "page does not state"
                            % (where, len(rows), column, sd["contributions_total"],
                               round(column_gap, 4), round(allowed, 4)))
        findings = [Finding(code=f.get("code", ""), note=f.get("note", ""),
                            points=f.get("points", 0), category=f.get("category", ""),
                            contribution=float(f.get("contribution") or 0))
                    for f in item.get("findings") or []]
        engine_score = scoring.finalize_score({f.code for f in findings}, z, model)
        ceiling = scoring.evidence_ceiling(findings, model)
        if ceiling is not None and engine_score > ceiling:
            engine_score = ceiling
            capped += 1
        linear = scoring.score_from_logit(z)
        if linear >= 100:
            at_top += 1
        if engine_score != item.get("score"):
            problems.append("%s prints %r and the engine's bridge gives %r from its own raw %r "
                            "and its %d finding(s)"
                            % (where, item.get("score"), engine_score, sd["raw_points"],
                               len(findings)))

    source = open(SCRIPT, encoding="utf-8").read()
    if FETCH not in source:
        problems.append("docs/app.js never fetches %s: the page would print no arithmetic at all"
                        % FETCH)

    if problems:
        for problem in problems:
            print("PROBLEM " + problem)
        print("examined %d replay item(s), %d capped by a ceiling, %d at the top of the scale, "
              "widest parts-to-whole gap %s, widest column-to-total gap %s, against span %s and %d "
              "anchor code(s)"
              % (len(items), capped, at_top, round(widest, 4), round(widest_column, 4),
                 scale.get("logit_span"),
                 len(scale.get("anchor_codes") or [])))
        return 1

    print("ok  %d replay item(s): intercept plus contributions is the stated raw logit on every "
          "one (widest gap %s, the published rounding), adding each row's printed contribution "
          "reconciles with the stated total within the two-decimal rounding (widest column gap %s), "
          "the engine's chain reproduces every score (%d capped by a ceiling, %d at the top of the "
          "scale), docs/data/score_scale.json is what phishscope/scoring.py gives today (span %s, "
          "anchors %s/%s/%s, ceilings %s/%s/%s) and docs/app.js reads it"
          % (len(items), round(widest, 4), round(widest_column, 4), capped, at_top,
             scale["logit_span"],
             scale["anchors"]["at_minus_span"], scale["anchors"]["at_zero"],
             scale["anchors"]["at_plus_span"], scale["ceilings"]["no_substantive_evidence"],
             scale["ceilings"]["only_no_evidence_codes"],
             scale["ceilings"]["bulk_marketing_no_anchor"]))
    return 0


if __name__ == "__main__":
    sys.exit(main())
