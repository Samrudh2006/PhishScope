"""Analyst-authored detectors: validation, matching, and the directory loader."""

from __future__ import annotations

import json
import os
import subprocess
import sys

import pytest

from phishscope import detectors
from phishscope.analyzer import analyze_file

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
PHISH = os.path.join(HERE, "fixtures", "signals", "phish-dmarc_fail.eml")
HAM = os.path.join(HERE, "fixtures", "signals", "ham-dmarc_fail.eml")

GOOD = {
    "version": 1,
    "name": "DMARC failure with a risky link",
    "codes": ["dmarc_fail", "risky_url"],
    "require_all": True,
    "min_score": 40,
    "note": "auth failed and a link carried risk",
}


@pytest.fixture(scope="module")
def phish():
    return analyze_file(PHISH)


def test_a_good_detector_validates():
    assert detectors.validate(GOOD) == []


def test_validation_names_what_is_wrong():
    assert any("version" in p for p in detectors.validate({**GOOD, "version": 9}))
    assert any("name" in p for p in detectors.validate({**GOOD, "name": ""}))
    assert any("codes" in p for p in detectors.validate({**GOOD, "codes": []}))
    assert any("not an evidence code" in p for p in detectors.validate({**GOOD, "codes": ["Bad Code"]}))
    assert any("min_score" in p for p in detectors.validate({**GOOD, "min_score": 140}))
    assert any("unknown fields" in p for p in detectors.validate({**GOOD, "surprise": 1}))


def test_require_all_needs_every_code(phish):
    both = detectors.apply(GOOD, phish)
    assert both["matched"] is True
    one_missing = detectors.apply({**GOOD, "codes": ["dmarc_fail", "not_a_real_code"]}, phish)
    assert one_missing["matched"] is False
    assert "missing evidence" in one_missing["reasons"][0]


def test_require_any_needs_one_code(phish):
    either = detectors.apply({**GOOD, "require_all": False, "codes": ["not_a_real_code", "dmarc_fail"]}, phish)
    assert either["matched"] is True
    none = detectors.apply({**GOOD, "require_all": False, "codes": ["not_a_real_code"]}, phish)
    assert none["matched"] is False


def test_score_floor_is_enforced(phish):
    above = detectors.apply({**GOOD, "min_score": 99}, phish)
    assert above["matched"] is True
    below = detectors.apply({**GOOD, "min_score": 100}, phish)
    assert below["matched"] is False or phish.score == 100


def test_an_invalid_detector_reports_instead_of_crashing(phish):
    result = detectors.apply({**GOOD, "codes": []}, phish)
    assert result["matched"] is False
    assert result["problems"]


def test_committed_rules_directory_loads_cleanly():
    good, bad = detectors.load_dir(os.path.join(ROOT, "rules"))
    assert bad == []
    assert good
    for detector in good:
        assert detectors.validate(detector) == []


def test_directory_loader_separates_the_broken_ones(tmp_path):
    (tmp_path / "ok.json").write_text(json.dumps(GOOD), encoding="utf-8")
    (tmp_path / "broken.json").write_text("{not json", encoding="utf-8")
    (tmp_path / "invalid.json").write_text(json.dumps({**GOOD, "codes": []}), encoding="utf-8")
    good, bad = detectors.load_dir(str(tmp_path))
    assert len(good) == 1
    assert len(bad) == 2


def test_cli_runs_the_committed_rules_against_a_message():
    result = subprocess.run(
        [sys.executable, "-m", "phishscope.cli", "detectors", "--dir", "rules", "--file", PHISH],
        cwd=ROOT, capture_output=True, text=True,
    )
    assert result.returncode == 0, result.stderr
    assert "Authentication failure with a risky link" in result.stdout
