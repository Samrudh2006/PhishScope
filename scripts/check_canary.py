#!/usr/bin/env python3
"""Two real messages that prove the tool still flags what it flagged yesterday.

Every guard in this repository checks that the tool does not say something false. None of
them checked that it still says the true thing, and a suite of negative tests stays green
while a detector quietly stops detecting. The headline number here is a false-positive rate:
a model that flags nothing scores a perfect 0% and every other guard would still pass.

So two committed real messages, both from the held-out corpus, with known verdicts:

  flagged.eml    scores in the malicious band and must stay there;
  just-under.eml scores a few points below the deployed cutoff and must stay below it.

The second one is what makes this a boundary test rather than a smoke test: it proves the
cutoff is where the policy says it is, not merely that something above it flags. The output
names the score, the cutoff and the findings that carried it, because a canary that only says
"flagged" cannot tell you whether the model moved or the threshold did.

A score that moves is not automatically a failure - a deliberate model change moves every
score - but it has to be looked at and the expectation updated here on purpose. That is the
whole point: the change is visible rather than silent.

    python3 scripts/check_canary.py
"""

from __future__ import annotations

import json
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from phishscope.analyzer import analyze_bytes  # noqa: E402
from phishscope.evaluate import flag_threshold  # noqa: E402

FIXTURES = os.path.join(ROOT, "tests", "fixtures", "canary")
EXPECTED = os.path.join(FIXTURES, "expected.json")

# How far a score may drift before this fails. Small enough to catch a silent model change,
# wide enough that a rebuild of the same engine on another machine does not cry wolf.
TOLERANCE = 2


def model_thresholds() -> dict:
    with open(os.path.join(ROOT, "phishscope", "weights.json"), encoding="utf-8") as fh:
        return json.load(fh)["thresholds"]


def analyse(name: str):
    with open(os.path.join(FIXTURES, name), "rb") as fh:
        return analyze_bytes(fh.read(), source=name)


def carriers(analysis) -> list[str]:
    """The findings that argued for the verdict, biggest first, named in the output."""
    for_risk = [f for f in analysis.findings if f.direction == "for"]
    for_risk.sort(key=lambda f: -f.points)
    return [f"{f.code} ({f.points:+g})" for f in for_risk[:3]]


def main() -> int:
    if not os.path.exists(EXPECTED):
        print("tests/fixtures/canary/expected.json is missing: the canary has no expectation",
              file=sys.stderr)
        return 1
    with open(EXPECTED, encoding="utf-8") as fh:
        expected = json.load(fh)
    cutoff = flag_threshold(model_thresholds())
    recorded_cutoff = expected.get("_cutoff")
    problems = []
    for name, want in sorted(expected.items()):
        if name.startswith("_"):
            continue  # the comment entry, not a message
        analysis = analyse(name)
        carried = carriers(analysis)
        flagged = analysis.score >= cutoff
        summary = (f"{name}: score {analysis.score}, cutoff {cutoff}, verdict {analysis.verdict}, "
                   f"carried by {', '.join(carried) if carried else 'nothing that argues for risk'}")
        if cutoff != recorded_cutoff:
            problems.append(
                f"{summary} - the deployed cutoff moved from the recorded {recorded_cutoff} to "
                f"{cutoff}. The model did not change; the policy did, and the canary has to be "
                f"re-recorded against the new policy on purpose")
            continue
        if flagged != want["flagged"]:
            problems.append(
                f"{summary} - expected {'flagged' if want['flagged'] else 'not flagged'}. "
                f"The scoring or the cutoff moved, or this fixture is no longer the message it was "
                f"recorded as; the output above names the score and the cutoff and claims neither "
                f"cause")
            continue
        if abs(analysis.score - want["score"]) > TOLERANCE:
            problems.append(
                f"{summary} - the score moved from the recorded {want['score']} and the cutoff "
                f"from the recorded {recorded_cutoff}. Either the scoring changed or the cutoff "
                f"moved; both are printed above and this check claims neither. A deliberate change "
                f"has to be looked at and re-recorded in expected.json on purpose")
            continue
        if not carried:
            problems.append(f"{summary} - nothing names why it is in this band")
            continue
        print(f"ok  {summary}")
    if problems:
        for problem in problems:
            print(f"FAIL {problem}", file=sys.stderr)
        return 1
    messages = [name for name in expected if not name.startswith("_")]
    print(f"ok  {len(messages)} canary message(s) still land where they are expected, "
          f"and the boundary is at {cutoff}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
