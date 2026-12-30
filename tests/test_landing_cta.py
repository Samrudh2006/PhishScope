"""One click from the landing page to a real result, held as a test.

The defect this covers was not a broken feature: the console worked, the sample worked, and
the button that promised them pointed at a section heading. A browser sweep found it because
a person's first click produced nothing.
"""

from __future__ import annotations

import os
import re

from scripts.check_landing_cta import main as check_cta

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def test_every_call_to_action_starts_a_run():
    assert check_cta([]) == 0


def test_the_landing_page_points_at_the_run_parameter():
    html = open(os.path.join(ROOT, "docs", "index.html"), encoding="utf-8").read()
    cta = re.search(r'<a\b[^>]*href="([^"]*)"[^>]*>\s*Use now\s*</a>', html, re.I)
    assert cta, "the landing page has no 'Use now' link"
    assert "console.html?run=1" in cta.group(1), cta.group(1)


def test_the_console_answers_the_run_parameter():
    js = open(os.path.join(ROOT, "docs", "engine.js"), encoding="utf-8").read()
    assert 'params.get("run") === "1"' in js, "the console does not read run=1"
    assert "loadSample" in js
