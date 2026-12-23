"""Streaming state: per-domain history, analyst suppression, sensors, bounds."""

from __future__ import annotations

import os

import pytest

from phishscope.stream import (
    DOMAIN_NOVEL_BONUS,
    MAX_ADJUSTMENT,
    TRUST_MIN_MESSAGES,
    TRUST_RELIEF,
    Profile,
    State,
    Triage,
    apply_baseline,
)

HERE = os.path.dirname(os.path.abspath(__file__))
FIXTURES = os.path.join(HERE, "fixtures", "signals")


def _raw(name: str) -> bytes:
    with open(os.path.join(FIXTURES, name), "rb") as fh:
        return fh.read()


class _Parsed:
    def __init__(self, domain, sender):
        self.from_domain = domain
        self.from_address = sender


class _Analysis:
    """A minimal stand-in for an Analysis, for the scoring path only."""

    def __init__(self, score, domain="example.com", sender="a@example.com"):
        self.parsed = _Parsed(domain, sender)
        self.findings = []
        self.score = score


def _analysis(score: int = 80, domain: str = "example.com", sender: str = "a@example.com"):
    return _Analysis(score, domain, sender)


def test_first_message_from_a_domain_is_marked_novel():
    state = State()
    base = state.baseline("mail.example.com", "a@mail.example.com")
    assert base.from_domain == "example.com"
    assert base.domain_messages_seen == 0
    assert base.adjustment == DOMAIN_NOVEL_BONUS + 2  # domain and sender both new
    assert any("first message" in note for note in base.notes)


def test_known_domain_earns_no_novelty_bonus_after_observation():
    state = State()
    triage = Triage(state=state)
    raw = _raw("phish-dmarc_fail.eml")
    triage.message(raw, sensor="mail")
    first_domain = next(iter(state.domains))
    base = state.baseline(first_domain, "a@nowhere.example")
    assert base.domain_messages_seen >= 1
    assert base.domain_first_seen
    assert base.adjustment < DOMAIN_NOVEL_BONUS + 2


def test_clean_history_earns_relief_only_after_enough_messages():
    state = State()
    profile = Profile(key="example.com", messages=TRUST_MIN_MESSAGES - 1, flagged=0)
    state.domains.touch("example.com", profile)
    base = state.baseline("example.com", "a@example.com")
    assert base.adjustment == 2  # sender still new, no relief yet

    profile.messages = TRUST_MIN_MESSAGES
    base = state.baseline("example.com", "a@example.com")
    assert base.adjustment == -TRUST_RELIEF + 2  # relief, plus the new sender
    assert any("none flagged" in note for note in base.notes)


def test_history_adjustment_is_bounded():
    state = State()
    profile = Profile(key="example.com", messages=10, flagged=0)
    state.domains.touch("example.com", profile)
    state.suppressions["other.com"] = {"domain": "other.com", "reason": "x"}
    base = state.baseline("example.com", "a@example.com")
    assert -MAX_ADJUSTMENT <= base.adjustment <= MAX_ADJUSTMENT


def test_analyst_mark_suppresses_a_message_without_its_own_evidence():
    state = State()
    triage = Triage(state=state)
    raw = _raw("ham-risky_attachment.eml")
    analysis, first = triage.message(raw, sensor="mail")
    domain = first.baseline.from_domain
    state.mark_benign(domain, "known partner campaign", analyst="analyst-1")
    _, second = triage.message(raw, sensor="mail")

    assert second.suppressed is True
    assert second.verdict == "benign"
    assert second.score <= second.static_score
    assert domain in second.action
    assert "known partner campaign" in second.action


def test_a_domain_mark_does_not_hide_authentication_failure():
    """Measured cost on 10,605 real messages: a domain mark suppressed 961 phish.

    The mark covers the domain, so a message that fails DMARC and scores in the
    malicious band keeps an alert of its own.
    """
    state = State()
    triage = Triage(state=state)
    raw = _raw("phish-dmarc_fail.eml")
    _, first = triage.message(raw, sensor="mail")
    domain = first.baseline.from_domain
    state.mark_benign(domain, "domain also sends newsletters", analyst="analyst-1")
    _, second = triage.message(raw, sensor="mail")

    assert second.suppression_withheld is True
    assert second.suppressed is False
    assert second.verdict == "suspicious"
    assert "Suppression withheld" in second.action
    assert domain in second.action


def test_suppression_needs_a_reason_and_a_domain():
    state = State()
    with pytest.raises(ValueError):
        state.mark_benign("", "reason")
    with pytest.raises(ValueError):
        state.mark_benign("example.com", "   ")


def test_unmark_restores_alerts():
    state = State()
    triage = Triage(state=state)
    raw = _raw("ham-risky_attachment.eml")
    _, first = triage.message(raw, sensor="mail")
    domain = first.baseline.from_domain
    state.mark_benign(domain, "checked by hand")
    _, suppressed = triage.message(raw, sensor="mail")
    assert suppressed.suppressed
    assert state.unmark(domain) is True
    _, restored = triage.message(raw, sensor="mail")
    assert restored.suppressed is False
    assert restored.score == restored.static_score
    assert state.unmark(domain) is False


def test_state_is_bounded():
    state = State(max_domains=3, max_senders=3)
    triage = Triage(state=state)
    for index in range(10):
        raw = _raw("ham-dmarc_fail.eml")
        triage.message(raw, sensor=f"feed-{index % 2}")
        state.domains.touch(f"d{index}.example", Profile(key=f"d{index}.example"))
    assert len(state.domains) <= 3
    assert len(state.senders) <= 3


def test_save_and_load_round_trip(tmp_path):
    state = State()
    triage = Triage(state=state)
    raw = _raw("phish-dmarc_fail.eml")
    _, verdict = triage.message(raw, sensor="mail-a")
    state.mark_benign(verdict.baseline.from_domain, "verified campaign", analyst="analyst-1")
    state.mark_processed("/tmp/x.eml", 120, 1700000000.0)
    path = tmp_path / "state.json"
    state.save(str(path))

    restored = State.load(str(path))
    assert restored.suppressions == state.suppressions
    assert restored.sensors == state.sensors
    assert len(restored.domains) == len(state.domains)
    assert restored.already_processed("/tmp/x.eml", 120, 1700000000.0)
    assert not restored.already_processed("/tmp/x.eml", 121, 1700000000.0)
    assert restored.stats()["bounds"]["max_domains"] == state.max_domains


def test_sensors_are_counted_separately_and_in_total():
    state = State()
    triage = Triage(state=state)
    raw = _raw("phish-dmarc_fail.eml")
    triage.message(raw, sensor="gateway")
    triage.message(raw, sensor="reports")
    stats = state.stats()
    assert stats["sensors"]["gateway"]["messages"] == 1
    assert stats["sensors"]["reports"]["messages"] == 1
    assert stats["messages"] == 2


def test_url_feed_bands_and_suppression():
    state = State()
    triage = Triage(state=state)
    row = triage.url("http://paypal-secure.tld/login/verify?session=1", sensor="url-feed")
    assert row["points"] > 0
    assert row["band"] in ("suspicious", "malicious")
    assert row["sensor"] == "url-feed"

    state.mark_benign(row["registrable_domain"], "our own marketing domain")
    row2 = triage.url("http://paypal-secure.tld/login/verify?session=2", sensor="url-feed")
    assert row2["suppressed"] is True
    assert row2["band"] == "benign"


def test_apply_baseline_never_exceeds_the_score_range():
    state = State()
    analysis = _analysis(score=99)
    base = state.baseline("brand-new.example", "a@brand-new.example")
    verdict = apply_baseline(analysis, base)
    assert verdict.score <= 100
    assert verdict.static_score == 99
    analysis_low = _analysis(score=1)
    base.suppressed = True
    base.suppression = {"domain": "brand-new.example", "reason": "known"}
    verdict_low = apply_baseline(analysis_low, base)
    assert verdict_low.score >= 0
