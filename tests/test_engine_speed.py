"""The console's cost figure, and the file it comes from.

The page states what a message costs in engine time. The number is not typed: it is
derived from the timing the analyser records on every run and stored in the committed
console capture, so the only way it can be wrong is if the derived file drifts from
the capture. That is what these tests check, because a stale cost figure reads as a
benchmark.
"""

from __future__ import annotations

import csv
import json
import os

from scripts.check_engine_speed import CAPTURE, OUT, summarise

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def _committed(path: str) -> dict:
    with open(os.path.join(ROOT, path), encoding="utf-8") as fh:
        return json.load(fh)


def test_the_committed_file_is_what_the_capture_produces():
    assert _committed(OUT) == summarise(os.path.join(ROOT, CAPTURE)), (
        "eval/results/engine_speed.json no longer matches the committed capture; "
        "run scripts/check_engine_speed.py")


def test_the_summary_covers_every_message_in_the_capture():
    summary = summarise(os.path.join(ROOT, CAPTURE))
    capture = _committed(CAPTURE)
    assert summary["n"] == len(capture["items"])
    assert sum(summary["by_verdict"].values()) == summary["n"]
    assert summary["engine_version"] == capture["engine_version"]


def test_the_percentiles_are_ordered():
    summary = summarise(os.path.join(ROOT, CAPTURE))
    assert 0 < summary["median_ms"] <= summary["p95_ms"] <= summary["max_ms"]
    assert summary["median_ms"] <= summary["mean_ms"] <= summary["max_ms"]


def test_the_held_out_split_is_the_population_and_its_tail_is_reported():
    """A median over a demo set reads as the cost of the product. The held-out split is
    the population the metrics are quoted on, and its p95 is the number a queue feels."""
    summary = summarise(os.path.join(ROOT, CAPTURE))
    held = summary["held_out"]
    assert held["n"] > summary["n"], "the held-out summary must cover more than the capture"
    assert 0 < held["median_ms"] <= held["p95_ms"] <= held["p99_ms"] <= held["max_ms"]
    assert held["slowest_tail_ratio"] >= 1.0
    predictions = os.path.join(ROOT, "eval", "results", "predictions_test.csv")
    with open(predictions, encoding="utf-8", newline="") as fh:
        rows = [row for row in csv.DictReader(fh) if row.get("verdict") != "error"]
    assert held["n"] == len(rows), "the timing must cover exactly the population the metrics are quoted on"
    # The timing is summarised from score_timing.json, not from the predictions file, and the
    # predictions file must not carry it: a column that changes on every run makes the whole
    # file non-reproducible, and a file whose diff is noise is a file whose diff gets ignored.
    assert "elapsed_ms" not in rows[0], (
        "predictions_test.csv must not carry wall-clock timing: it is the one column that is "
        "not reproducible from a clone, and it lives in eval/results/score_timing.json")
    assert held["runtime"], "the timing has to name the machine and the interpreter it came from"


def test_the_figure_says_it_is_a_floor_and_not_the_console_speed():
    """The capture is CPython; the console is WebAssembly, which is slower. A page that
    stated this number as the console's speed would be wrong in the flattering direction."""
    summary = summarise(os.path.join(ROOT, CAPTURE))
    assert "WebAssembly" in summary["caveat"]
    assert "CPython" in summary["runtime"]
