"""Scoring behaviour: determinism, ordering, and the verdict bands."""

from __future__ import annotations

import os

from phishscope.analyzer import analyze_bytes
from phishscope.scoring import load_model, verdict_for

HERE = os.path.dirname(os.path.abspath(__file__))
PHISH = os.path.join(HERE, "fixtures", "signals", "phish-dmarc_fail.eml")
def _first_ham():
    import json
    signals = json.load(open(os.path.join(HERE, "fixtures", "signals.json")))
    for entry in signals.values():
        if entry["label"] == "ham":
            return os.path.join(HERE, os.path.relpath(entry["path"], "tests"))
    raise FileNotFoundError("no ham fixture")


HAM = _first_ham()


def _analyze(path: str):
    return analyze_bytes(open(path, "rb").read(), source=path)


def test_score_is_deterministic():
    first = _analyze(PHISH)
    second = _analyze(PHISH)
    assert first.score == second.score
    assert [f.code for f in first.findings] == [f.code for f in second.findings]


def test_phishing_scores_above_ham():
    assert _analyze(PHISH).score > _analyze(HAM).score


def test_score_bounds_and_bands():
    analysis = _analyze(PHISH)
    assert 0 <= analysis.score <= 100
    assert analysis.verdict in {"malicious", "suspicious", "benign"}
    model = load_model()
    assert verdict_for(100, model)[0] == "malicious"
    assert verdict_for(0, model)[0] == "benign"


def test_findings_carry_contributions():
    analysis = _analyze(PHISH)
    assert analysis.findings
    assert any(abs(f.contribution) > 0 for f in analysis.findings)


def test_json_output_round_trips():
    import json
    payload = json.loads(json.dumps(_analyze(PHISH).to_dict(), default=str))
    assert payload["tool"]["name"] == "phishscope"
    assert "findings" in payload and "authentication" in payload


def test_advance_fee_fraud_is_named_and_changes_no_score():
    """A 419 message gets a name, not a bigger number.

    The score already escalates advance-fee fraud at the shipped threshold; what
    it did not do was say what the message was, so a 419 read the same as a
    security newsletter. The finding is zero points on purpose, and this test is
    what keeps it that way.
    """
    from phishscope.scoring import Finding, _name_fraud

    markers = [Finding("reward_language", "", 4.0, "content"),
               Finding("urgency_language", "", 3.0, "content")]
    named = _name_fraud(markers)
    added = [f for f in named if f.code == "advance_fee_fraud"]
    assert len(added) == 1
    assert added[0].points == 0
    assert "2 of 4" in added[0].note

    # One marker is not a pattern.
    assert not [f for f in _name_fraud(markers[:1]) if f.code == "advance_fee_fraud"]


def test_the_fraud_name_does_not_move_a_real_message_score():
    before = _analyze(PHISH)
    assert not [f for f in before.findings if f.code == "advance_fee_fraud"] or \
        all(f.points == 0 for f in before.findings if f.code == "advance_fee_fraud")
