"""The browser record, verified as far as a clone can verify it.

"It runs in your browser with no install, no account and no key" is the one claim here a
clone cannot regenerate: it happened once, in a real tab. What makes it trustworthy is that
the part which can be checked is checked - the verdict and score the browser showed must be
what this engine produces from the same committed sample - and that the record says when it
was taken and what it does not cover.
"""

from __future__ import annotations

import json
import re
import os

from phishscope.analyzer import __version__ as engine_version
from phishscope.analyzer import analyze_bytes
from scripts.check_console_browser import main as check_record

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def _record() -> dict:
    with open(os.path.join(ROOT, "eval", "results", "console_browser.json"), encoding="utf-8") as fh:
        return json.load(fh)


def test_the_record_passes_its_own_guard():
    assert check_record() == 0


def test_the_engine_reproduces_what_the_browser_showed():
    record = _record()
    with open(os.path.join(ROOT, record["sample"]), "rb") as fh:
        analysis = analyze_bytes(fh.read(), source=record["sample"])
    assert analysis.verdict == record["verdict"]
    assert analysis.score == record["score"]
    assert analysis.version == engine_version


def test_the_record_carries_a_date_and_says_what_it_does_not_cover():
    record = _record()
    # A date, not a year: the record is refreshed when the demo is re-measured, and pinning the
    # year turned a correct refresh into a failure.
    assert re.fullmatch(r"\d{4}-\d{2}-\d{2}", record["checked_on"]), record["checked_on"]
    assert "spot check" in record["caveat"]
    assert "cold" in record["engine_ready_note"], (
        "the record has to say which figure is warm and which is cold")
    assert record["cold_load"]["analysis_ms"] > record["analysis_ms"], (
        "a cold load costs more than a warm one, or one of the two is mislabelled")


def test_the_record_is_a_browser_run_and_not_a_local_one():
    record = _record()
    assert record["url"].startswith("https://samrudh2006.github.io/PhishScope/")
    assert "install" in record["browser"] and "account" in record["browser"]
