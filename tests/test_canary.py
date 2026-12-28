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
