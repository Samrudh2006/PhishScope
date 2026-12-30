"""The positive canary: two real messages that must still land where they landed yesterday.

Every other guard here checks that the tool does not say something false. This one checks that
it still says the true thing, which is the failure a suite of negative tests cannot see: a
detector that stops detecting keeps every "no false positive" guard green, and a false-positive
rate of 0% reads as an improvement.
"""

from __future__ import annotations

import json
import os
import subprocess
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SCRIPT = os.path.join(ROOT, "scripts", "check_canary.py")
EXPECTED = os.path.join(ROOT, "tests", "fixtures", "canary", "expected.json")


def _run() -> subprocess.CompletedProcess:
    return subprocess.run([sys.executable, SCRIPT], cwd=ROOT, capture_output=True, text=True)


def test_the_canaries_still_land_where_they_are_expected():
    result = _run()
    assert result.returncode == 0, result.stdout + result.stderr
    assert "flagged.eml: score" in result.stdout
    assert "cutoff" in result.stdout


def test_the_canary_names_what_carried_it():
    """A canary that only says "flagged" cannot tell you whether the model or the threshold
    moved, so the output has to name the findings and the cutoff."""
    result = _run()
    assert "carried by" in result.stdout
    for line in result.stdout.splitlines():
        if line.startswith("ok  ") and ".eml:" in line:
            assert "carried by" in line and "cutoff" in line, line


def test_both_sides_of_the_boundary_are_held():
    with open(EXPECTED, encoding="utf-8") as fh:
        expected = json.load(fh)
    messages = {name: want for name, want in expected.items() if not name.startswith("_")}
    assert any(want["flagged"] for want in messages.values()), "no canary above the cutoff"
    assert any(not want["flagged"] for want in messages.values()), "no canary below the cutoff"


def test_a_canary_that_stops_being_flagged_fails():
    original = open(EXPECTED, encoding="utf-8").read()
    try:
        document = json.loads(original)
        for name, want in document.items():
            if not name.startswith("_") and want["flagged"]:
                want["flagged"] = False
                break
        with open(EXPECTED, "w", encoding="utf-8") as fh:
            json.dump(document, fh, indent=2)
        result = _run()
        assert result.returncode == 1
        assert "expected not flagged" in result.stderr
    finally:
        with open(EXPECTED, "w", encoding="utf-8") as fh:
            fh.write(original)


def test_every_scoring_mechanism_has_a_canary():
    """One known-positive per mechanism, so a zeroed weight or a detector that stops matching
    goes red by name instead of leaving a green suite behind."""
    with open(EXPECTED, encoding="utf-8") as fh:
        mechanisms = json.load(fh)["_mechanisms"]
    assert len(mechanisms) >= 20, f"only {len(mechanisms)} mechanisms have a canary"
    for code, want in mechanisms.items():
        if want.get("fixture") is None:
            # A mechanism that never carries a verdict at the deployed cutoff has evidence
            # instead of a fixture. The evidence has to name its cutoff and its population;
            # never_carrier_problem is what checks it against the measurement.
            marker = want.get("never_top_carrier")
            assert marker, f"{code} has neither a fixture nor a marker"
            assert marker["cutoff"] and marker["checked"] and marker["population"], code
            continue
        assert os.path.exists(os.path.join(ROOT, "tests", "fixtures", "canary", want["fixture"])), code
        assert want["points"] > 0, code


def test_a_mechanism_that_is_overtaken_is_named():
    """The overtake branch: the mechanism still fires, but something else now carries the
    message more, so the canary no longer proves the mechanism decides anything."""
    sys.path.insert(0, os.path.join(ROOT, "scripts"))
    import check_canary

    with open(EXPECTED, encoding="utf-8") as fh:
        expected = json.load(fh)
    # html_only fires at +2 on the link_only_body message, where link_only_body carries +4,
    # so recording html_only as the mechanism under test exercises exactly the overtake case.
    entry = dict(expected["_mechanisms"]["link_only_body"])
    problems = check_canary.check_mechanisms({"_mechanisms": {"html_only": entry}}, 50)
    assert problems, "an overtaken mechanism was not reported"
    assert "html_only" in problems[0] and "link_only_body" in problems[0], problems[0]


def test_a_tie_is_not_an_overtaking():
    """Two findings at the same points are both the reason the message scores what it does.
    Which one lands first in a points-sorted list is the sort's stability, not the model, and
    a canary that goes red on a tie is measuring Python rather than the mechanism. This was a
    real red: dkim_unsigned at +2 tied with dmarc_none at +2 and the check called it overtaken.
    """
    sys.path.insert(0, os.path.join(ROOT, "scripts"))
    import check_canary

    class Finding:
        def __init__(self, code, points):
            self.code, self.points = code, points

    tie = [Finding("other", 7), Finding("mine", 7)]
    assert check_canary.overtaken_by(tie, "mine") is None, "a tie was reported as an overtaking"
    # Order matters not: the tied finding first is the case the old check failed on.
    assert check_canary.overtaken_by([Finding("mine", 7), Finding("other", 7)], "mine") is None

    beaten = [Finding("other", 9), Finding("mine", 7)]
    winner = check_canary.overtaken_by(beaten, "mine")
    assert winner is not None and winner.code == "other", "a strict overtaking was not reported"
    assert check_canary.overtaken_by([Finding("mine", 7)], "mine") is None


def test_a_never_carrier_marker_is_falsifiable():
    """The marker says "this code never carries a verdict at this cutoff". The carriers file is
    the measurement. A guard that only ever explains a silence is a story; this one has to go
    red when the fact changes, so both directions are pinned here."""
    sys.path.insert(0, os.path.join(ROOT, "scripts"))
    import check_canary

    marker = {"cutoff": 47, "checked": 3094, "in_top_group": 0}
    quiet = {"cutoff": 47, "codes": {"spf_neutral": {"top_group": 0, "top_group_and_flagged": 0}}}
    assert check_canary.never_carrier_problem("spf_neutral", marker, quiet, 47) is None

    # the direction that matters: a later run finds it carrying something
    noisy = {"cutoff": 47, "codes": {"spf_neutral": {"top_group": 3, "top_group_and_flagged": 2}}}
    problem = check_canary.never_carrier_problem("spf_neutral", marker, noisy, 47)
    assert problem and "stale" in problem, problem

    # a policy move makes the marker stale even if the counts are unchanged
    moved = check_canary.never_carrier_problem("spf_neutral", marker, quiet, 50)
    assert moved and "cutoff" in moved, moved

    # and a marker with no measurement behind it is not a pass
    absent = check_canary.never_carrier_problem("spf_neutral", marker, {}, 47)
    assert absent and "no measurement" in absent, absent
