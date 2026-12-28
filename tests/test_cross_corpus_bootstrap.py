"""The cross-corpus intervals, and the claim that rests on them.

The page argues that transfer fails differently in each direction: one keeps its
ranking and loses its operating point, the other loses its ranking. That is a
comparison of two measurements, so it is only a claim if the two intervals are
separated. These tests read the committed file, not a fresh run, because a stale
bootstrap is the failure mode a reader would never notice.
"""

from __future__ import annotations

import json
import os

import pytest

np = pytest.importorskip(
    "numpy", reason="the bootstrap test needs numpy; the engine itself is stdlib-only")

from scripts.cross_corpus import bootstrap

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def _cross() -> dict:
    with open(os.path.join(ROOT, "eval", "results", "cross_corpus.json"), encoding="utf-8") as fh:
        return json.load(fh)


def test_the_bootstrap_is_seeded_and_reproducible():
    rng = np.random.default_rng(7)
    scores = np.concatenate([rng.normal(60, 15, 200), rng.normal(30, 15, 200)])
    labels = np.array([1.0] * 200 + [0.0] * 200)
    first = bootstrap(scores, labels, 50.0, iterations=200, seed=11)
    second = bootstrap(scores, labels, 50.0, iterations=200, seed=11)
    assert first == second, "the bootstrap is not reproducible from its seed"
    assert first["seed"] == 11 and first["iterations"] == 200


def test_the_interval_brackets_the_point_estimate():
    for key in ("pot_to_nazario", "nazario_to_pot"):
        block = _cross()[key]
        low, high = block["bootstrap"]["auc"]
        assert low <= block["test_auc"] <= high, key
        low, high = block["bootstrap"]["f1"]
        assert low <= block["test"]["f1"] <= high, key


def test_the_two_directions_are_separated_on_ranking():
    """If this ever fails, the sentence on the page and in the README is wrong and has
    to be rewritten: the finding is the gap, not either number on its own."""
    cross = _cross()
    better = cross["pot_to_nazario"]["bootstrap"]["auc"]
    worse = cross["nazario_to_pot"]["bootstrap"]["auc"]
    assert worse[1] < better[0], (worse, better)


def test_the_committed_run_states_how_many_resamples_it_used():
    for key in ("pot_to_nazario", "nazario_to_pot"):
        block = _cross()[key]["bootstrap"]
        assert block["iterations"] >= 1000, block["iterations"]
        assert isinstance(block["seed"], int), block["seed"]
