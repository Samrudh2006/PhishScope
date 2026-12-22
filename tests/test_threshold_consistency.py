"""The evaluator and the shipped verdict must use the same cutoff.

Scores are integers in 0-100 but the model threshold is a float chosen on the
dev split (46.5 in the current model). ``int(round(46.5))`` is 46 in Python -
banker's rounding - which reported every message scoring 46 as flagged even
though the product flags from 47. These tests pin the rule.
"""

from __future__ import annotations

import math

import pytest

from phishscope.evaluate import flag_threshold


def test_half_threshold_rounds_up():
    assert flag_threshold({"malicious": 46.5}) == 47
    assert flag_threshold({"malicious": 36.5}) == 37


def test_whole_threshold_is_unchanged():
    assert flag_threshold({"malicious": 47.0}) == 47
    assert flag_threshold({"malicious": 70}) == 70


@pytest.mark.parametrize("threshold", [36.5, 46.5, 50.0, 52.5, 70.0, 95.0])
def test_integer_scores_flag_identically(threshold):
    cutoff = flag_threshold({"malicious": threshold})
    for score in range(0, 101):
        assert (score >= cutoff) == (score >= threshold), (score, threshold, cutoff)


def test_rounded_float_would_have_disagreed():
    """Guards the regression itself: 46.5 must not be reported as 46."""
    assert int(round(46.5)) != math.ceil(46.5)
    assert flag_threshold({"malicious": 46.5}) == math.ceil(46.5)
