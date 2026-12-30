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
CARRIERS = os.path.join(ROOT, "eval", "results", "mechanism_carriers.json")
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


def overtaken_by(for_risk, code: str):
    """The finding that beats this code outright, or None.

    A tie is not an overtaking. Two findings at the same points are both the reason the
    message scores what it does, and which one lands first in a points-sorted list is the
    sort's stability, not the model. This check used to require the code to be the strict
    first element, so a canary went red the moment another finding tied with it - a test
    measuring Python's sort rather than the mechanism. Only strictly more points counts.
    """
    mine = [f for f in for_risk if f.code == code]
    if not mine:
        return None
    best = mine[0].points
    for finding in for_risk:
        if finding.code != code and finding.points > best:
            return finding
    return None


def never_carrier_problem(code: str, marker: dict, carriers: dict, cutoff: int) -> str | None:
    """Why a "never the top carrier" marker no longer holds, or None.

    The marker is the declaration; eval/results/mechanism_carriers.json is the measurement.
    This compares the two, so the marker cannot outlive the fact it was written for: if a
    later run finds a held-out phishing message that this code carries and that flags, the
    count is no longer zero and the marker is stale.
    """
    if not carriers:
        return (f"{code}: marked never the top carrier at {marker.get('cutoff')} but "
                f"eval/results/mechanism_carriers.json is missing, so the marker is a claim with "
                f"no measurement behind it")
    if carriers.get("cutoff") != cutoff:
        return (f"{code}: the marker was written at cutoff {marker.get('cutoff')} and the deployed "
                f"cutoff is {cutoff}; re-record it against the policy that is actually shipping")
    entry = (carriers.get("codes") or {}).get(code)
    if entry is None:
        return (f"{code}: marked never the top carrier, but the carrier measurement does not "
                f"mention it at all - the marker and the file disagree about which codes exist")
    carrying = entry.get("top_group_and_flagged", 0)
    if carrying:
        return (f"{code}: marked never the top carrier at {cutoff}, but {carrying} held-out phishing "
                f"message(s) now carry it and flag; the marker is stale and this mechanism decides "
                f"something again")
    return None


def check_mechanisms(expected: dict, cutoff: int) -> list[str]:
    """One real message per scoring mechanism, each chosen because that mechanism carried it.

    This is what makes a broken mechanism visible by name: a weight zeroed, a detector that
    stops matching, or a message that quietly stops parsing all read as that mechanism going
    red, while the other twenty-odd stay green.
    """
    problems = []
    mechanisms = expected.get("_mechanisms", {})
    carriers = {}
    if os.path.exists(CARRIERS):
        with open(CARRIERS, encoding="utf-8") as fh:
            carriers = json.load(fh)
    for code, want in sorted(mechanisms.items()):
        if "never_top_carrier" in want:
            marker = want["never_top_carrier"]
            problem = never_carrier_problem(code, marker, carriers, cutoff)
            if problem:
                problems.append(problem)
                continue
            print(f"ok  {code}: never the top carrier at {cutoff} - top group on "
                  f"{marker['in_top_group']} of {marker['checked']} held-out phishing messages, "
                  f"none of them flagged (eval/results/mechanism_carriers.json)")
            continue
        path = os.path.join(FIXTURES, want["fixture"])
        with open(path, "rb") as fh:
            analysis = analyze_bytes(fh.read(), source=want["fixture"])
        for_risk = sorted([f for f in analysis.findings if f.direction == "for"],
                          key=lambda f: -f.points)
        mine = [f for f in for_risk if f.code == code]
        if analysis.score < cutoff:
            problems.append(f"{code}: the message scores {analysis.score}, below the cutoff {cutoff} "
                            f"- it no longer flags at all")
            continue
        if not mine:
            problems.append(f"{code}: the message still scores {analysis.score} but this mechanism no "
                            f"longer fires on it; the findings that do are "
                            f"{', '.join(f.code for f in for_risk[:3]) or 'none'}")
            continue
        points = mine[0].points
        if abs(points - want["points"]) > TOLERANCE:
            problems.append(f"{code}: its weight moved from {want['points']:+g} to {points:+g} points "
                            f"on the message that used to carry it")
            continue
        overtaken = overtaken_by(for_risk, code)
        if overtaken:
            problems.append(f"{code}: it still fires at {points:+g} but {overtaken.code} "
                            f"({overtaken.points:+g}) now carries the message more, so the mechanism "
                            f"has been overtaken and this canary no longer proves it decides anything")
            continue
        tied = [f for f in for_risk if f.points == points and f.code != code]
        tie_note = (f", tied with {', '.join(f'{f.code} ({f.points:+g})' for f in tied)}"
                    if tied else "")
        print(f"ok  {code}: {points:+g} points, score {analysis.score}, cutoff {cutoff}{tie_note}, "
              f"top carrier on {want['corpus_messages_with_it_on_top']} held-out phishing messages")
    return problems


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
    problems.extend(check_mechanisms(expected, cutoff))
    if problems:
        for problem in problems:
            print(f"FAIL {problem}", file=sys.stderr)
        return 1
    messages = [name for name in expected if not name.startswith("_")]
    mechanisms = expected.get("_mechanisms", {})
    print(f"ok  {len(messages)} canary message(s) still land where they are expected, "
          f"the boundary is at {cutoff}, and {len(mechanisms)} mechanism(s) still fire and still "
          f"carry their messages")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
