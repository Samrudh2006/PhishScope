"""The bands: what a clean message and a spoofed one must each be called.

This is the check that would have caught the two drifts that actually happened. A real
GitHub release notice - SPF, DKIM and DMARC all passing - scored 41 and read as suspicious,
because the fitted intercept carries the corpus's phishing-heavy base rate and nothing in
the code stopped it from deciding a verdict on its own. The console also ran an older
weights file than the calibration on the page described. Both are band failures: a clean
message in the suspicious band, and a model that was not the published one.

So: real messages, the band each must land in, read from the model that ships rather than
typed, and the weights the console loads must be the weights the page measures.
"""

from __future__ import annotations

import glob
import json
import os

import pytest

from phishscope.analyzer import analyze_bytes
from phishscope.evaluate import load_cache

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
FIXTURES = os.path.join(ROOT, "tests", "fixtures")


def _model() -> dict:
    with open(os.path.join(ROOT, "phishscope", "weights.json"), encoding="utf-8") as fh:
        return json.load(fh)


def _bands() -> tuple[int, int]:
    thresholds = _model()["thresholds"]
    return int(thresholds["suspicious"]), int(thresholds["malicious"])


def _analyse(path: str):
    with open(path, "rb") as fh:
        return analyze_bytes(fh.read(), source=os.path.basename(path))


def test_a_fully_authenticated_clean_message_is_benign():
    """The reported defect, as a fixture: real list mail with SPF, DKIM and DMARC passing."""
    analysis = _analyse(os.path.join(FIXTURES, "calibration", "clean-authenticated.eml"))
    suspicious, _ = _bands()
    assert analysis.verdict == "benign", (
        f"a fully authenticated clean message scored {analysis.score} and read as "
        f"{analysis.verdict}; the suspicious band starts at {suspicious}")
    assert analysis.score < suspicious
    # and the reason is visible: nothing in it argues for risk
    assert not [f for f in analysis.findings if f.direction == "for"], [
        (f.code, f.points) for f in analysis.findings]


def test_a_known_spoof_is_still_malicious():
    """The clean case must not have been fixed by lowering everything."""
    analysis = _analyse(os.path.join(FIXTURES, "signals", "phish-subject_brand.eml"))
    _, malicious = _bands()
    assert analysis.verdict == "malicious"
    assert analysis.score >= malicious
    assert [f for f in analysis.findings if f.direction == "for"]


@pytest.mark.parametrize("path", sorted(glob.glob(os.path.join(FIXTURES, "signals", "phish-*.eml"))))
def test_every_phishing_fixture_reaches_at_least_suspicious(path: str):
    analysis = _analyse(path)
    suspicious, _ = _bands()
    assert analysis.verdict in ("suspicious", "malicious"), (
        f"{os.path.basename(path)} scored {analysis.score} and read as {analysis.verdict}")


def test_the_console_runs_the_weights_the_page_measures():
    """The second drift: docs/engine/weights.json was an older model than the calibration
    the page published, so the console scored mail with something nobody had measured."""
    with open(os.path.join(ROOT, "phishscope", "weights.json"), "rb") as fh:
        package = fh.read()
    with open(os.path.join(ROOT, "docs", "engine", "weights.json"), "rb") as fh:
        console = fh.read()
    assert package == console, "the browser copy of the weights is not the shipped model"


def test_a_message_with_no_evidence_cannot_be_suspicious():
    """The rule behind the fix, stated where a change to it will fail: a verdict needs
    something that argues for it."""
    suspicious, _ = _bands()
    analysis = _analyse(os.path.join(FIXTURES, "calibration", "clean-authenticated.eml"))
    for_risk = [f for f in analysis.findings if f.direction == "for"]
    if not for_risk:
        assert analysis.score < suspicious
