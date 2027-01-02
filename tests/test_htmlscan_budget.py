"""The tag bound keeps the evidence that arrives early and stops walking a document that will not end.

One held-out message carries 125,000 start tags - the corpus caps bodies at 200 KB - and walking
them was 71% of its analysis. The scanner now stops at MAX_START_TAGS and keeps what it has.

What these tests pin is the part that could go wrong: a message whose evidence is in the first few
hundred tags must still produce it, a document inside the budget must still be read to its end, and
the partial result must be a real result rather than an exception that escapes.
"""

from __future__ import annotations

from phishscope import htmlscan


def _document(tags: int, payload_at: int, payload: str) -> str:
    parts = ["<html><body>"]
    for i in range(tags):
        if i == payload_at:
            parts.append(payload)
        parts.append("<div><span>row %d</span></div>" % i)
    parts.append("</body></html>")
    return "".join(parts)


def test_evidence_early_in_a_huge_document_is_still_found():
    html = _document(40_000, 50, '<form action="/login"><input type="password" name="pw"></form>')
    result = htmlscan.scan_html(html)
    assert result.has_password_field is True, (
        "a password field at tag 50 of a 40,000-tag document has to be found: the bound stops the "
        "walk, it does not throw away what was already read")


def test_a_document_inside_the_budget_is_read_to_its_end():
    html = _document(3_000, 2_900, '<div style="display:none">you have been selected as a winner</div>')
    result = htmlscan.scan_html(html)
    assert result.hidden_text, (
        "hidden text at tag 2,900 of a 3,000-tag document is inside the budget and has to be read")


def test_the_walk_stops_instead_of_parsing_forever():
    import time
    html = _document(60_000, 10, '<div>x</div>')
    started = time.perf_counter()
    result = htmlscan.scan_html(html)
    elapsed = time.perf_counter() - started
    assert result is not None
    assert elapsed < 0.5, (
        "60,000 tags took %.3fs: the bound is not stopping the parser" % elapsed)
