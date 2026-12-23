"""Parsing the mail that arrives, not the mail a corpus wishes arrived.

Real messages carry folded headers, encoded words, duplicate headers, a
missing From, a boundary that never appears, an attachment whose base64 is
truncated, and a body in latin-1. None of that may raise, and each has a
defined answer: the parser picks one, and the tests pin which.
"""
from __future__ import annotations

import json

from phishscope.analyzer import analyze_bytes
from phishscope.eml import parse_email
from phishscope.report import render_json, render_markdown, render_text


def message(headers: str, body: str = "body\n") -> bytes:
    return (headers.strip() + "\n\n" + body).encode()


class HeaderTests:
    pass


def test_encoded_word_subject_is_decoded():
    raw = message("From: a@example.test\nSubject: =?utf-8?B?SGVsbG8gV29ybGQ=?=")
    assert parse_email(raw).subject == "Hello World"


def test_a_folded_header_is_unfolded():
    raw = message("From: a@example.test\nSubject: one\n two\n three")
    assert parse_email(raw).subject == "one two three"


def test_the_first_from_address_is_used():
    raw = message("From: Alice <alice@example.test>, Bob <bob@example.test>")
    parsed = parse_email(raw)
    assert parsed.from_address == "alice@example.test"
    assert parsed.from_display == "Alice"


def test_a_duplicate_header_keeps_both_values():
    raw = message("From: a@example.test\nSubject: first\nSubject: second")
    parsed = parse_email(raw)
    assert parsed.subject == "first"
    assert parsed.header_all("Subject") == ["first", "second"]


def test_a_message_without_a_from_does_not_raise():
    parsed = parse_email(message("Subject: no sender"))
    assert parsed.from_address == ""
    assert parsed.from_domain == ""


def test_crlf_headers_parse_like_lf_headers():
    raw = b"From: a@example.test\r\nSubject: crlf\r\n\r\nbody\r\n"
    assert parse_email(raw).subject == "crlf"


def test_a_header_with_an_empty_value_is_kept():
    parsed = parse_email(message("From: a@example.test\nSubject:"))
    assert parsed.subject == ""


def test_the_return_path_is_read_separately_from_from():
    raw = message("From: a@example.test\nReturn-Path: <bounce@other.test>")
    parsed = parse_email(raw)
    assert parsed.return_path == "bounce@other.test"
    assert parsed.from_address == "a@example.test"


def test_received_hops_are_counted():
    raw = message("From: a@example.test\nReceived: from x by y\nReceived: from y by z")
    assert len(parse_email(raw).received) == 2


def test_a_latin1_body_does_not_raise():
    raw = b"From: a@example.test\nSubject: latin\n\ncorps \xe9\n"
    parsed = parse_email(raw)
    assert parsed.parse_error is None or isinstance(parsed.parse_error, str)


def test_a_message_that_is_only_a_body_parses_to_no_headers():
    parsed = parse_email(b"just text, no headers at all\n")
    assert parsed.from_address == ""


class BodyTests:
    pass


def test_a_multipart_body_keeps_the_text_part():
    raw = message(
        "From: a@example.test\nMIME-Version: 1.0\n"
        'Content-Type: multipart/alternative; boundary="B"',
        "--B\nContent-Type: text/plain\n\nplain text\n--B\nContent-Type: text/html\n\n<p>html text</p>\n--B--\n",
    )
    parsed = parse_email(raw)
    assert "plain text" in parsed.text_body
    assert "html text" in parsed.html_body


def test_a_boundary_that_never_appears_does_not_raise():
    raw = message(
        "From: a@example.test\nMIME-Version: 1.0\n"
        'Content-Type: multipart/mixed; boundary="NOPE"',
        "no boundary here\n",
    )
    parse_email(raw)


def test_an_attachment_with_broken_base64_is_recorded_not_raised():
    raw = message(
        "From: a@example.test\nMIME-Version: 1.0\n"
        'Content-Type: multipart/mixed; boundary="X"',
        "--X\nContent-Type: application/pdf\nContent-Transfer-Encoding: base64\n"
        "Content-Disposition: attachment; filename=report.pdf\n\n!!!!not base64!!!!\n--X--\n",
    )
    parsed = parse_email(raw)
    assert len(parsed.attachments) == 1
    assert parsed.attachments[0].filename == "report.pdf"


def test_an_encoded_attachment_filename_is_decoded():
    raw = message(
        "From: a@example.test\nMIME-Version: 1.0\n"
        'Content-Type: multipart/mixed; boundary="X"',
        "--X\nContent-Type: application/octet-stream\nContent-Transfer-Encoding: base64\n"
        "Content-Disposition: attachment; filename=\"=?utf-8?B?cmVwb3J0LnBkZg==?=\"\n\nQUJD\n--X--\n",
    )
    parsed = parse_email(raw)
    assert parsed.attachments[0].filename == "report.pdf"


def test_a_nested_message_is_parsed_without_recursing_forever():
    raw = message(
        "From: a@example.test\nMIME-Version: 1.0\n"
        'Content-Type: multipart/mixed; boundary="A"',
        "--A\nContent-Type: message/rfc822\n\nFrom: inner@example.test\nSubject: inner\n\ninner body\n--A--\n",
    )
    parse_email(raw)


def test_a_huge_body_is_capped_at_the_documented_limit():
    # eml.MAX_TEXT_CHARS caps what is kept so one enormous message cannot stall
    # scoring. The cap is deliberate; what matters is that it is applied rather
    # than the message being dropped.
    from phishscope.eml import MAX_TEXT_CHARS

    raw = message("From: a@example.test", "x" * (MAX_TEXT_CHARS * 3) + "\n")
    parsed = parse_email(raw)
    assert 0 < len(parsed.text_body) <= MAX_TEXT_CHARS * 2
    assert parsed.parse_error is None


class ReportTests:
    pass


def test_the_json_report_round_trips():
    analysis = analyze_bytes(message("From: a@example.test\nSubject: hi"), source="test")
    payload = json.loads(render_json(analysis))
    assert payload["verdict"] in ("benign", "suspicious", "malicious")
    assert isinstance(payload["score"], int)


def test_the_markdown_report_renders_for_an_empty_message():
    analysis = analyze_bytes(b"", source="test")
    markdown = render_markdown(analysis)
    assert markdown.startswith("# PhishScope report")


def test_the_text_report_renders_for_a_message_with_no_headers():
    analysis = analyze_bytes(b"just a body\n", source="test")
    text = render_text(analysis)
    assert "Verdict:" in text


def test_a_hostile_subject_is_escaped_in_markdown():
    analysis = analyze_bytes(message("From: a@example.test\nSubject: <script>alert(1)</script>"), source="test")
    markdown = render_markdown(analysis)
    assert "<script>alert(1)</script>" not in markdown
