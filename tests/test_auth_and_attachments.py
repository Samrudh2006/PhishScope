"""Header authentication and attachment inspection, case by case.

These are the two places where the tool reads a claim rather than text: what the
receiving server said about SPF, DKIM and DMARC, and what a file actually is
underneath its name. Each shape below is one a real message carries.
"""
from __future__ import annotations

import unittest

from phishscope.attachments import double_extension, extension, has_macros, sniff
from phishscope.auth import parse_authentication_results, parse_dkim_signatures

AR = "mx.example; {mechanism}"


def _parse(header: str) -> dict:
    return parse_authentication_results([header])


def test_spf_fail_is_read_with_its_identity():
    parsed = _parse("mx.example; spf=fail smtp.mailfrom=evil.example")
    assert parsed["spf"][0].result == "fail"
    assert parsed["spf"][0].domain == "evil.example"


def test_spf_pass_for_a_different_domain_keeps_both_domains():
    parsed = _parse("mx.example; spf=pass smtp.mailfrom=esp.example; dmarc=fail header.from=bank.example")
    assert parsed["spf"][0].domain == "esp.example"
    assert parsed["dmarc"][0].domain == "bank.example"


def test_dkim_pass_records_the_signing_domain():
    parsed = _parse("mx.example; dkim=pass header.d=bank.example")
    assert parsed["dkim"][0].result == "pass"
    assert parsed["dkim"][0].domain == "bank.example"


def test_dmarc_none_is_not_read_as_a_pass():
    parsed = _parse("mx.example; dmarc=none header.from=bank.example")
    assert parsed["dmarc"][0].result == "none"


def test_several_mechanisms_in_one_header_are_all_kept():
    parsed = _parse("mx.example; spf=fail smtp.mailfrom=a.example; dkim=fail header.d=a.example; "
                    "dmarc=fail header.from=a.example")
    assert len(parsed["spf"]) == 1
    assert len(parsed["dkim"]) == 1
    assert len(parsed["dmarc"]) == 1


def test_an_empty_header_yields_no_mechanisms():
    assert parse_authentication_results([""]) == {}


def test_a_header_without_known_mechanisms_yields_nothing():
    assert parse_authentication_results(["mx.example; nothing=here"]) == {}


def test_two_headers_are_both_parsed():
    parsed = parse_authentication_results([
        "mx1.example; spf=pass smtp.mailfrom=a.example",
        "mx2.example; spf=fail smtp.mailfrom=a.example",
    ])
    assert [m.result for m in parsed["spf"]] == ["pass", "fail"]


def test_a_signature_yields_domain_selector_and_algorithm():
    parsed = parse_dkim_signatures(["v=1; a=rsa-sha256; d=bank.example; s=2024; bh=AAA; b=BBB"])
    assert parsed[0]["domain"] == "bank.example"
    assert parsed[0]["selector"] == "2024"
    assert parsed[0]["algorithm"] == "rsa-sha256"


def test_canonicalization_is_read_when_present():
    parsed = parse_dkim_signatures(["v=1; a=rsa-sha256; d=a.example; s=s; c=relaxed/relaxed; bh=A; b=B"])
    assert parsed[0]["canonicalization"] == "relaxed/relaxed"


def test_signed_headers_are_kept_in_order():
    parsed = parse_dkim_signatures(["v=1; a=rsa-sha256; d=a.example; s=s; h=from:to:subject; bh=A; b=B"])
    assert parsed[0]["signed_headers"] == ["from", "to", "subject"]


def test_an_empty_signature_list_is_empty():
    assert parse_dkim_signatures([]) == []


def test_a_garbage_signature_does_not_raise():
    parse_dkim_signatures(["v=1; this is not a signature"])


def test_a_windows_executable_is_recognised_by_its_magic():
    assert sniff(b"MZ\x90\x00" + b"\x00" * 200, "invoice.pdf") == "windows_executable"


def test_a_pdf_is_recognised_by_its_magic():
    assert sniff(b"%PDF-1.7\n" + b"\x00" * 100, "invoice.pdf") == "pdf"


def _zip(entries: dict) -> bytes:
    import io
    import zipfile

    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as archive:
        for name, payload in entries.items():
            archive.writestr(name, payload)
    return buffer.getvalue()


def test_a_plain_zip_is_a_zip_container():
    assert sniff(_zip({"notes.txt": "hello"}), "archive.zip") == "zip_container"


def test_an_office_archive_is_recognised_as_an_office_document():
    payload = _zip({"word/document.xml": "<w:document/>"})
    assert sniff(payload, "invoice.docx") == "ooxml_document"


def test_unrecognised_bytes_are_unknown_rather_than_guessed():
    assert sniff(b"plain text with no magic", "notes.txt") == "unknown"


def test_a_double_extension_is_named():
    assert double_extension("invoice.pdf.exe") == "pdf.exe"
    assert double_extension("photo.jpg.scr") == "jpg.scr"


def test_a_single_extension_is_not_a_double_extension():
    assert double_extension("invoice.pdf") is None


def test_an_extension_is_lowercased():
    assert extension("INVOICE.PDF") == "pdf"


def test_a_macro_bearing_office_file_is_flagged():
    payload = _zip({"word/document.xml": "<w:document/>", "word/vbaProject.bin": b"\x00" * 32})
    assert sniff(payload, "invoice.docm") == "ooxml_document"
    assert has_macros(payload, "ooxml_document") is True


def test_a_plain_office_file_has_no_macros():
    payload = _zip({"word/document.xml": "<w:document/>"})
    assert has_macros(payload, "ooxml_document") is False


def test_a_corrupt_office_archive_is_not_a_macro_file():
    assert has_macros(b"PK\x03\x04not really a zip", "ooxml_document") is False
