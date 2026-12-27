"""The console's data files and the engine's detectors have to agree."""

from __future__ import annotations

import json
import os

from phishscope import detectors

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
SAMPLE = os.path.join(ROOT, "docs", "data", "stream-sample.jsonl")
RULES = os.path.join(ROOT, "rules")


def _rows():
    with open(SAMPLE, "r", encoding="utf-8") as fh:
        return [json.loads(line) for line in fh if line.strip()]


def test_stream_sample_is_real_stream_output():
    rows = _rows()
    assert len(rows) >= 40
    for row in rows:
        assert {"sensor", "score", "verdict", "ts", "top_findings"} <= set(row)
        assert isinstance(row["score"], int)
        assert row["verdict"] in ("malicious", "suspicious", "benign")


def test_stream_sample_covers_more_than_one_sensor():
    sensors = {row["sensor"] for row in _rows()}
    assert len(sensors) >= 2


def test_stream_sample_carries_a_real_suppression():
    suppressed = [row for row in _rows() if row["suppressed"]]
    assert suppressed
    assert "Suppressed by analyst mark on" in suppressed[0]["action"]


def test_committed_rules_are_valid_detectors():
    good, bad = detectors.load_dir(RULES)
    assert bad == []
    assert good, "at least one detector must be committed"


def test_the_console_writes_the_schema_the_engine_reads():
    # The console's form fields and the loader must agree on these keys.
    for detector in detectors.load_dir(RULES)[0]:
        assert set(detector) <= detectors.ALLOWED
        assert detector["version"] == detectors.DETECTOR_VERSION


def test_the_visitors_own_result_has_a_place_of_its_own():
    """A live result must not read as one more row in the precomputed queue.

    The console opens on a 92-row sample, so a visitor who scans their own file
    needs the page to say whose result is on screen. Three things have to be
    wired for that: the band that sets the sample queue aside, the button that
    brings it back, and the strip in the detail pane that names the supplied
    message. Each is one id in the markup and one reference in the script, and
    this test fails if either half goes missing.
    """
    with open(os.path.join(ROOT, "docs", "console.html"), encoding="utf-8") as fh:
        markup = fh.read()
    with open(os.path.join(ROOT, "docs", "app.js"), encoding="utf-8") as fh:
        script = fh.read()
    with open(os.path.join(ROOT, "docs", "engine.js"), encoding="utf-8") as fh:
        engine = fh.read()

    for element in ("ownBar", "ownBarText", "btnShowSample", "dOwn"):
        assert f'id="{element}"' in markup, f"{element} is missing from console.html"
        assert element in script, f"{element} is in the markup and not wired in app.js"

    # the queue filter and the name the result came from
    assert "mineOnly" in script
    assert 'origin === "live"' in script
    assert "suppliedAs" in script
    assert 'addIncident(analysis, "live", name)' in engine
    assert "Your result, from the message you supplied" in engine
