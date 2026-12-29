"""The headline numbers must recompute from a committed file, not only agree with each other.

The corpus packs are gitignored, so nobody can re-run the evaluation from a clone. They can
recompute every pooled and per-source number from `eval/results/predictions_test.csv`, and this
proves both halves of that: it recomputes clean, and it goes red when one row's score is moved.
"""

from __future__ import annotations

import csv
import os
import subprocess
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SCRIPT = os.path.join(ROOT, "scripts", "check_metrics_recompute.py")
PREDICTIONS = os.path.join(ROOT, "eval", "results", "predictions_test.csv")


def _run(predictions: str | None = None) -> subprocess.CompletedProcess:
    command = [sys.executable, SCRIPT]
    if predictions:
        command += ["--predictions", predictions]
    return subprocess.run(command, cwd=ROOT, capture_output=True, text=True)


def _copy_with(tmp_path, mutate) -> str:
    with open(PREDICTIONS, newline="", encoding="utf-8") as fh:
        rows = list(csv.DictReader(fh))
    fields = list(rows[0].keys())
    mutate(rows)
    target = os.path.join(str(tmp_path), "predictions.csv")
    with open(target, "w", newline="", encoding="utf-8") as fh:
        writer = csv.DictWriter(fh, fieldnames=fields)
        writer.writeheader()
        writer.writerows(rows)
    return target


def test_every_committed_number_recomputes_from_the_predictions():
    result = _run()
    assert result.returncode == 0, result.stdout + result.stderr
    assert "recompute exactly" in result.stdout
    for key in ("precision", "recall", "f1", "ham_false_positive_rate"):
        assert f"pooled {key}" in result.stdout, key


def test_a_moved_positive_row_fails(tmp_path):
    def mutate(rows):
        for row in rows:
            if row["label"] == "phishing" and int(row["score"]) >= 60:
                row["score"] = "5"
                return

    result = _run(_copy_with(tmp_path, mutate))
    assert result.returncode == 1
    assert "pooled recall" in result.stderr


def test_a_ham_row_pushed_over_the_cutoff_fails(tmp_path):
    def mutate(rows):
        for row in rows:
            if row["label"] == "ham" and int(row["score"]) < 50:
                row["score"] = "90"
                return

    result = _run(_copy_with(tmp_path, mutate))
    assert result.returncode == 1
    assert "ham_false_positive_rate" in result.stderr or "pooled fp" in result.stderr


def test_the_guard_states_what_it_cannot_recompute():
    """The dev split, the fit and the alternative model come from data that is not committed, and
    the output has to name them rather than leave a reader assuming full coverage."""
    result = _run()
    assert "not recomputable from this file" in result.stdout
    assert "dev_pooled" in result.stdout


def test_the_modern_slice_recomputes():
    """It used to be the one published number nobody could check; the predictions carry its
    membership now, so the guard has to cover it."""
    result = _run()
    assert result.returncode == 0, result.stdout + result.stderr
    for key in ("n", "precision", "recall", "ham_false_positive_rate"):
        assert "modern slice " + key in result.stdout, key
    assert "test_modern_slice" not in result.stdout.split("not recomputable")[-1]
