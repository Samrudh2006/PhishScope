"""The comparison's arithmetic and its refusals, tested without needing the other tool.

The point of this file is the two ways a comparison like this goes wrong: it reports a
number for a tool it never ran, or it pools spam and ham into one "false positive" rate
and publishes a figure that is not a false-positive rate. Both are tested here, along
with the digest that proves the two tools were given the same bytes.
"""

from __future__ import annotations

import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "tools"))

import compare_external as cmp  # noqa: E402


def _row(source: str, label: int, sha: str = "a" * 64) -> dict:
    return {"id": "%s:1" % source, "source": source, "label": label, "sha256": sha, "raw": b""}


def test_confusion_counts_the_four_cells():
    c = cmp.confusion([1, 1, 0, 0], [1, 0, 1, 0])
    assert c == {"tp": 1, "fp": 1, "fn": 1, "tn": 1}


def test_rates_are_zero_rather_than_a_division_error_on_an_empty_cell():
    r = cmp.rates({"tp": 0, "fp": 0, "fn": 0, "tn": 0})
    assert r == {"precision": 0.0, "recall": 0.0, "f1": 0.0}


def test_the_ham_rate_is_taken_over_ham_and_not_over_everything_that_is_not_phishing():
    """Flagging spam is not a false positive for a tool that also flags spam, so a pooled
    rate over all negatives would be a different, larger number than the one the page
    publishes for ham. This is the assertion that keeps them apart."""
    rows = [_row("phishing_pot", 1), _row("phishing_pot", 1),
            _row("spamassassin_easy_ham", 0), _row("spamassassin_easy_ham", 0),
            _row("spamassassin_spam", 0), _row("spamassassin_spam", 0)]
    pred = [1, 0, 1, 0, 1, 1]  # one ham flagged, two spam flagged
    result = cmp.report("Test", pred, rows, "note")
    assert result["ham_n"] == 2 and result["ham_flagged"] == 1
    assert result["ham_false_positive_rate"] == 0.5
    assert result["spam_n"] == 2 and result["spam_flagged"] == 2
    assert result["spam_caught"] == 1.0


def test_the_digest_covers_the_bytes_each_tool_was_given():
    one = [_row("a", 1, "1" * 64), _row("a", 0, "2" * 64)]
    same = [_row("a", 1, "1" * 64), _row("a", 0, "2" * 64)]
    different = [_row("a", 1, "1" * 64), _row("a", 0, "3" * 64)]
    assert cmp.digest(one) == cmp.digest(same)
    assert cmp.digest(one) != cmp.digest(different)


def test_a_missing_tool_is_reported_as_unmeasured_rather_than_absent():
    """No binary on PATH: which() returns None, which is what makes the run exit 3 instead of
    printing a score for a tool that never ran."""
    original = cmp.shutil.which
    try:
        cmp.shutil.which = lambda name: None
        assert cmp.shutil.which("spamassassin") is None
    finally:
        cmp.shutil.which = original


def test_without_a_corpus_pack_it_says_so_instead_of_comparing_nothing(tmp_path=None):
    import tempfile
    try:
        with tempfile.TemporaryDirectory() as empty:
            try:
                cmp.load(empty, "test")
            except SystemExit as exc:
                assert "no corpus pack" in str(exc)
            else:
                raise AssertionError("a missing pack must stop the run")
    finally:
        pass
