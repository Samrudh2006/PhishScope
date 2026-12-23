"""The nightly gate has to fail on a drop, not just print one."""

from __future__ import annotations

import json
import os
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
SCRIPT = os.path.join(ROOT, "scripts", "nightly_regression.py")


def _run(args, cwd=ROOT):
    return subprocess.run([sys.executable, SCRIPT, *args], cwd=cwd,
                          capture_output=True, text=True)


def test_committed_baseline_passes():
    result = _run(["--baseline", "eval/results/nightly_baseline.json"])
    assert result.returncode == 0, result.stderr
    assert "no drop" in result.stdout


def test_a_raised_baseline_fails_the_gate(tmp_path):
    with open(os.path.join(ROOT, "eval/results/nightly_baseline.json"), "r", encoding="utf-8") as fh:
        baseline = json.load(fh)
    baseline["precision"] = round(baseline["precision"] + 0.05, 4)
    path = tmp_path / "raised.json"
    path.write_text(json.dumps(baseline), encoding="utf-8")
    result = _run(["--baseline", str(path)])
    assert result.returncode == 1
    assert "REGRESSED" in result.stdout
    assert "precision" in result.stderr


def test_missing_baseline_is_an_error_not_a_pass(tmp_path):
    result = _run(["--baseline", str(tmp_path / "absent.json")])
    assert result.returncode == 2
    assert "no baseline" in result.stderr


def test_the_baseline_records_the_engine_it_was_measured_with():
    with open(os.path.join(ROOT, "eval/results/nightly_baseline.json"), "r", encoding="utf-8") as fh:
        baseline = json.load(fh)
    assert baseline["engine"]
    assert baseline["messages"] == 300
    assert "not the 5,116-message" in baseline["note"]
