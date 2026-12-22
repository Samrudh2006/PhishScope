"""Every weighted evidence code must fire on a real phishing sample and stay
quiet on real ham. The fixtures are messages taken from the public corpora;
signals.json records which code each one is expected to trigger."""

from __future__ import annotations

import json
import os

import pytest

from phishscope.analyzer import analyze_bytes

HERE = os.path.dirname(os.path.abspath(__file__))
SIGNALS = json.load(open(os.path.join(HERE, "fixtures", "signals.json")))
PHISH = {k: v for k, v in SIGNALS.items() if v["label"] == "phish"}
HAM = {k: v for k, v in SIGNALS.items() if v["label"] == "ham"}


def _codes(path: str) -> set[str]:
    raw = open(os.path.join(HERE, os.path.relpath(path, "tests")), "rb").read()
    return {f.code for f in analyze_bytes(raw, source=path).findings}


@pytest.mark.parametrize("key", sorted(PHISH))
def test_phishing_fixture_fires_its_signal(key):
    entry = PHISH[key]
    codes = _codes(entry["path"])
    assert entry["code"] in codes, f"{entry['code']} did not fire on {entry['path']}"


@pytest.mark.parametrize("key", sorted(HAM))
def test_ham_fixture_does_not_fire(key):
    entry = HAM[key]
    codes = _codes(entry["path"])
    assert entry["code"] not in codes, f"{entry['code']} fired on ham {entry['path']}"


def test_every_weighted_code_has_a_fixture():
    weights = json.load(open(os.path.join(HERE, "..", "phishscope", "weights.json")))["weights"]
    covered = {entry["code"] for entry in PHISH.values()}
    missing = sorted(set(weights) - covered)
    assert not missing, f"no phishing fixture covers: {missing}"
