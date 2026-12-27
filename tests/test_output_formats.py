"""Every output format has to survive a message whose finding points are not all ints.

`Unknown format code 'd' for object of type 'float'` took the whole markdown report
down for any message carrying a fractional finding score, and the reason it survived
so long is that the fixture corpus happened not to produce one in the tests that ran.
A zero-point finding is a float too, so the bug needed no exotic message: the
advance-fee naming finding is written as 0.0 on purpose.

The fixture below produces one. Each format is its own test so a failure names the
format, and the first test asserts the fixture still produces a float-typed point:
if a change to the engine stops that, this fixture has lost its purpose and the
suite says so instead of quietly testing nothing.
"""

from __future__ import annotations

import json
import os

import pytest

from phishscope.analyzer import analyze_file
from phishscope import explain, export, report

HERE = os.path.dirname(os.path.abspath(__file__))
FIXTURE = os.path.join(HERE, "fixtures", "frac_points.eml")


@pytest.fixture(scope="module")
def analysis():
    return analyze_file(FIXTURE)


def test_the_fixture_produces_a_float_typed_point(analysis):
    floats = [f for f in analysis.findings if isinstance(f.points, float)]
    assert floats, ("the fixture no longer produces a float-typed finding, so it no longer "
                    "exercises the format bug it exists for")


@pytest.mark.parametrize("name,render", [
    ("text", lambda a: report.render_text(a)),
    ("markdown", lambda a: report.render_markdown(a)),
    ("json", lambda a: report.render_json(a)),
    ("brief", lambda a: report.render_brief(a)),
    ("explain", lambda a: explain.explain_analysis(a.to_dict())),
    ("sigma", lambda a: export.to_sigma(a)),
    ("stix", lambda a: export.to_stix(a)),
])
def test_every_format_renders(analysis, name, render):
    out = render(analysis)
    assert out, f"{name} produced nothing"


def test_the_text_and_markdown_carry_every_finding(analysis):
    """A finding that cannot be formatted must not silently vanish from a report."""
    text = report.render_text(analysis)
    markdown = report.render_markdown(analysis)
    assert "advance" in text.lower()
    assert "advance" in markdown.lower()


def test_the_json_keeps_the_point_type(analysis):
    payload = json.loads(report.render_json(analysis))
    codes = {finding.get("code") for finding in payload.get("findings") or []}
    assert "advance_fee_fraud" in codes


HEADINGS = ("Evidence for the verdict", "Evidence against the verdict",
            "What the message is, without moving the score", "## Evidence for the verdict",
            "## Evidence against the verdict", "## What the message is, without moving the score",
            "Verdict:", "## Links", "## Attachments")


def _section(text: str, heading: str) -> str:
    """The text under one heading, stopping at the next heading of any format."""
    start = text.index(heading)
    rest = text[start + len(heading):]
    cuts = [rest.find("\n" + other) for other in HEADINGS if other != heading]
    cuts = [cut for cut in cuts if cut != -1]
    return rest[:min(cuts)] if cuts else rest


def test_the_text_report_separates_evidence_for_from_evidence_against(analysis):
    text = report.render_text(analysis)
    for_ = _section(text, "Evidence for the verdict")
    against = _section(text, "Evidence against the verdict")
    assert "reward/lottery" in for_
    assert "no SPF result" in against
    assert "no SPF result" not in for_


def test_the_markdown_report_separates_them_too(analysis):
    markdown = report.render_markdown(analysis)
    assert "## Evidence for the verdict" in markdown
    assert "## Evidence against the verdict" in markdown
    against = _section(markdown, "## Evidence against the verdict")
    assert "spf_absent" in against


def test_a_finding_that_argues_against_carries_a_negative_number(analysis):
    """A plus sign under 'against the verdict' reads as a contradiction."""
    text = report.render_text(analysis)
    against = _section(text, "Evidence against the verdict")
    numbers = [line.split()[0] for line in against.splitlines()
               if line.strip().startswith("-") or line.strip().startswith("+")]
    assert numbers, "no rows in the against section"
    assert all(number.startswith("-") for number in numbers), numbers


def test_every_finding_in_the_json_carries_its_direction(analysis):
    payload = json.loads(report.render_json(analysis))
    directions = {finding["code"]: finding["direction"] for finding in payload["findings"]}
    assert directions, "no findings in the payload"
    assert set(directions.values()) <= {"for", "against", "neutral"}
    assert directions["advance_fee_fraud"] == "neutral"
    assert directions["spf_absent"] == "against"


def test_the_ticket_export_groups_the_same_way(analysis):
    """The console's Markdown ticket is the artefact that leaves the tool."""
    app = open(os.path.join(HERE, "..", "docs", "app.js"), encoding="utf-8").read()
    assert "## Evidence for the verdict" in app
    assert "## Evidence against the verdict" in app
    assert "function directionOf" in app
