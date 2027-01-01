"""Sigma and STIX export: the output has to say what the finding said."""

from __future__ import annotations

import json
import os

import pytest

from phishscope.analyzer import analyze_file
from phishscope.export import (
    evidence_codes,
    fingerprint,
    to_sigma,
    to_stix,
    validate_sigma,
    validate_stix,
)

HERE = os.path.dirname(os.path.abspath(__file__))
SIGNALS = os.path.join(HERE, "fixtures", "signals")

PHISH = os.path.join(SIGNALS, "phish-dmarc_fail.eml")
HAM = os.path.join(SIGNALS, "ham-credential_request.eml")


@pytest.fixture(scope="module")
def phish():
    return analyze_file(PHISH)


@pytest.fixture(scope="module")
def ham():
    return analyze_file(HAM)


def test_sigma_carries_every_evidence_code_that_fired(phish):
    text = to_sigma(phish)
    assert validate_sigma(text, phish) == []
    for code in evidence_codes(phish):
        assert f"      - {code}" in text


def test_sigma_level_follows_the_verdict(phish, ham):
    assert "level: high" in to_sigma(phish)
    assert "level: low" in to_sigma(ham)


def test_sigma_validator_catches_a_rule_that_lost_a_code(phish):
    text = to_sigma(phish)
    broken = text.replace(f"      - {evidence_codes(phish)[0]}\n", "", 1)
    problems = validate_sigma(broken, phish)
    assert any("missing from the rule" in problem for problem in problems)


def test_sigma_validator_catches_a_wrong_level(phish):
    text = to_sigma(phish).replace("level: high", "level: low")
    assert any("does not match verdict" in problem for problem in validate_sigma(text, phish))


def test_sigma_parses_as_yaml_when_a_parser_is_available(phish):
    yaml = pytest.importorskip("yaml")
    document = yaml.safe_load(to_sigma(phish))
    assert document["title"].startswith("PhishScope")
    assert document["logsource"]["category"] == "email"
    assert document["detection"]["condition"] == "selection_codes"
    assert set(document["detection"]["selection_codes"]["phishscope.evidence"]) == set(
        evidence_codes(phish)
    )
    assert document["level"] in ("high", "medium", "low")


def test_stix_bundle_validates_and_names_the_host_it_flagged(phish):
    bundle = to_stix(phish)
    assert validate_stix(bundle) == []
    patterns = [obj["pattern"] for obj in bundle["objects"] if obj["type"] == "indicator"]
    assert any("kolabokoliya.vip" in pattern for pattern in patterns)


def test_stix_ids_are_stable_across_calls(phish):
    first = to_stix(phish)
    second = to_stix(phish)
    assert [obj["id"] for obj in first["objects"]] == [obj["id"] for obj in second["objects"]]
    assert first["id"] == second["id"]


def test_stix_report_references_every_indicator(phish):
    bundle = to_stix(phish)
    indicators = {obj["id"] for obj in bundle["objects"] if obj["type"] == "indicator"}
    report = next(obj for obj in bundle["objects"] if obj["type"] == "report")
    assert set(report["object_refs"]) == indicators


def test_stix_validator_catches_a_dangling_reference(phish):
    bundle = to_stix(phish)
    report = next(obj for obj in bundle["objects"] if obj["type"] == "report")
    report["object_refs"] = report["object_refs"] + ["indicator--00000000-0000-0000-0000-000000000000"]
    assert any("not in the bundle" in problem for problem in validate_stix(bundle))


def test_stix_validator_catches_a_missing_pattern(phish):
    bundle = to_stix(phish)
    indicator = next(obj for obj in bundle["objects"] if obj["type"] == "indicator")
    del indicator["pattern"]
    assert any("missing pattern" in problem for problem in validate_stix(bundle))


def test_export_is_deterministic(phish):
    assert fingerprint(phish) == fingerprint(analyze_file(PHISH))


def test_stix_is_json_serialisable(phish):
    text = json.dumps(to_stix(phish))
    assert json.loads(text)["type"] == "bundle"


def test_the_export_timestamp_is_the_message_date_and_not_the_clock(phish):
    """The bundle's timestamps come from the message, so the same bytes export the same bytes.

    They were written from the clock until the nightly caught two analyses of one file a
    second apart producing different bundles. The fixture's own Date header is
    Sat, 18 Apr 2026 20:58:15 +0000.
    """
    bundle = to_stix(phish)
    assert bundle["objects"][0]["created"] == "2026-04-18T20:58:15Z"
    assert to_sigma(phish).count("date: 2026/04/18") == 1
