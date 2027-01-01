"""The per-link cost and the body cap: a limit of the tool, measured.

Two things are guarded here. The cap the page states must be the cap the engine applies,
read from `phishscope.eml` rather than typed in a sentence that can drift from the code.
And the per-link cost must stay in the band it was measured at: a change that makes URL
handling quadratic would pass every functional test and turn a 195 KB message from 27 ms
into a stall, which is the kind of regression a cost figure exists to catch.
"""

from __future__ import annotations

import json
import os
import statistics
import sys
import time

from phishscope.analyzer import analyze_bytes
from phishscope.eml import MAX_TEXT_CHARS

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "scripts"))

import check_url_cost  # noqa: E402  (the guard's own calibration, so this normalises the same way)
COMMITTED = os.path.join(ROOT, "eval", "results", "url_cost.json")


def _committed() -> dict:
    with open(COMMITTED, encoding="utf-8") as fh:
        return json.load(fh)


def _message(links: int) -> bytes:
    body = b"".join(b"<a href='http://evil%d.example/path/%d'>click</a>" % (i, i)
                    for i in range(links))
    return b"Content-Type: text/html\r\nSubject: links\r\n\r\n" + body


def _time(links: int) -> tuple[float, int]:
    raw = _message(links)
    started = time.perf_counter()
    analysis = analyze_bytes(raw, source="url-cost-test")
    elapsed = (time.perf_counter() - started) * 1000
    return elapsed, len(analysis.urls)


def test_the_committed_cap_is_the_cap_the_engine_applies():
    committed = _committed()
    assert committed["body_cap_chars"] == MAX_TEXT_CHARS, (
        f"the page states {committed['body_cap_chars']:,} characters, "
        f"phishscope.eml applies {MAX_TEXT_CHARS:,}")


def test_the_cap_actually_bites():
    """A message with more links than fit in the cap must lose links, or the limit the
    page states is not the limit a user meets."""
    measured = _committed()["body_cap_measured"]
    assert measured is not None, "no message in the committed set exceeded the cap"
    assert measured["analysed_urls"] < measured["links_in_message"]
    assert measured["links_not_read"] == measured["links_in_message"] - measured["analysed_urls"]


def test_the_per_link_cost_is_still_in_the_band_it_was_measured_at():
    """Normalised by the same calibration workload the guard uses, so this measures the engine
    and not the machine. A raw comparison here would repeat the guard's own defect: it went red
    on a 3.10 CI runner while the code was unchanged."""
    committed = _committed()
    assert committed.get("calibration_ms"), (
        "the committed file carries no calibration figure, so this cannot be compared across "
        "machines: run scripts/check_url_cost.py --write")
    calibration = check_url_cost.calibrate()
    elapsed, analysed = _time(1000)
    rate = elapsed / max(1, analysed)
    normalised = rate / calibration
    ceiling = committed["ms_per_link_max_per_calibration"] * committed["tolerance_factor"]
    assert normalised <= ceiling, (
        f"{normalised:.6f} ms per link per ms of calibration ({rate:.3f} ms per link on a "
        f"machine whose calibration took {calibration} ms), committed "
        f"{committed['ms_per_link_max_per_calibration']} with a "
        f"{committed['tolerance_factor']}x tolerance")


def test_cost_grows_with_links_and_not_faster_than_linearly():
    """Ten times the links may not cost far more than ten times the time. A quadratic
    extraction would fail here long before anyone noticed it in a browser."""
    small = statistics.median(_time(500)[0] for _ in range(3))
    large = statistics.median(_time(5000)[0] for _ in range(3))
    assert large < small * 20, (small, large)
