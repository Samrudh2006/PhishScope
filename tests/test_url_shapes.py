"""The URL shapes that decide a verdict.

A link is where a phish either succeeds or gives itself away, so the extractor
has to see the shapes a sender can hide behind: a bare IP, a punycode host, a
`javascript:` handler, a data URI, a redirect wrapper, an off-domain brand name
and a link whose text and destination disagree.
"""
from __future__ import annotations

import unittest

from phishscope.analyzer import analyze_bytes
from phishscope.eml import parse_email
from phishscope.intel import registrable_domain
from phishscope.urls import extract_urls, looks_like_url


def message(body: str, headers: str = "From: a@example.test\nSubject: t") -> bytes:
    return (headers.strip() + "\n\n" + body).encode()


def urls_of(body: str):
    parsed = parse_email(message(body))
    return extract_urls(parsed)


class UrlShapeTests(unittest.TestCase):
    pass


def test_a_bare_ip_link_is_extracted():
    records = urls_of("http://203.0.113.9/login\n")
    assert any("203.0.113.9" in (r.host or r.raw) for r in records)


def test_a_punycode_host_is_extracted_and_marked():
    records = urls_of("http://xn--pypal-4ve.example/login\n")
    assert records
    assert any("xn--" in (r.host or r.raw) for r in records)


def test_a_javascript_handler_is_not_a_link():
    assert not looks_like_url("javascript:alert(1)")


def test_a_plain_https_url_is_a_url():
    assert looks_like_url("https://example.test/path")


def test_a_mailto_in_the_body_is_not_extracted_as_a_link():
    assert urls_of("write to mailto:a@example.test\n") == []


def test_a_data_uri_in_an_anchor_is_not_extracted_as_a_link():
    body = '<a href="data:text/html;base64,PHNjcmlwdD4=">open</a>'
    assert urls_of(body) == []


def test_a_url_in_a_list_unsubscribe_header_is_extracted():
    # It is a URL the sender wrote, so it is recorded; the score is what decides
    # whether it matters, and a mailing-list unsubscribe is not a phish signal.
    raw = message("From: a@example.test\nList-Unsubscribe: <https://list.example/u?x=1>", "body\n")
    records = extract_urls(parse_email(raw))
    assert any("list.example" in (r.raw or "") for r in records)


def test_the_registered_domain_of_a_subdomain_is_the_parent():
    assert registrable_domain("login.secure.bank.example") == "bank.example"


def test_the_registered_domain_of_a_two_label_host_is_itself():
    assert registrable_domain("bank.example") == "bank.example"


def test_an_html_anchor_whose_text_and_href_disagree_is_extracted():
    body = '<a href="http://evil.test/login">https://bank.example/login</a>'
    records = urls_of(body)
    assert any("evil.test" in (r.raw or "") for r in records)


def test_a_quoted_url_in_an_attachment_name_is_not_a_link():
    raw = (
        "From: a@example.test\nMIME-Version: 1.0\n"
        'Content-Type: multipart/mixed; boundary="X"\n\n'
        "--X\nContent-Type: application/octet-stream\nContent-Transfer-Encoding: base64\n"
        'Content-Disposition: attachment; filename="http://evil.test/a.pdf"\n\nQUJD\n--X--\n'
    ).encode()
    parsed = parse_email(raw)
    assert len(parsed.attachments) == 1
    records = extract_urls(parsed)
    assert not any("evil.test" in (r.raw or "") for r in records)


def test_the_same_url_twice_is_one_record():
    records = urls_of("http://evil.test/a\nhttp://evil.test/a\n")
    assert len([r for r in records if "evil.test/a" in (r.raw or "")]) == 1


def test_a_very_long_url_is_extracted_without_truncating_the_host():
    long_path = "a" * 5000
    records = urls_of("http://evil.test/%s\n" % long_path)
    assert any("evil.test" in (r.host or r.raw) for r in records)


def test_a_url_in_a_plain_text_body_is_found():
    records = urls_of("Please visit https://evil.test/verify to continue\n")
    assert any("evil.test" in (r.raw or "") for r in records)


def test_no_links_means_no_records():
    assert urls_of("nothing to click here\n") == []


def test_a_credential_form_posting_offsite_raises_the_score():
    body = ('<form action="http://evil.test/collect" method="post">'
            '<input name="password" type="password"></form>')
    analysis = analyze_bytes(message(body, "From: a@example.test\nSubject: verify your account\n"
                                            "Content-Type: text/html"), source="test")
    codes = {finding.code for finding in analysis.findings}
    assert "form_posts_offsite" in codes or "password_form" in codes


def test_a_billing_path_is_not_a_credential_path():
    """A path that names a bill is not a path that asks for a password.

    The token list used to carry commerce and generic words beside the credential
    ones, so github.com/settings/billing scored as "credential-harvest wording in
    path: billing" - a false positive on every SaaS invoice in a corporate inbox.
    The words that name a credential action still fire; the ones that name a
    transaction do not.
    """
    from phishscope.urls import URLRecord, analyze_url

    def flags(url: str) -> list[str]:
        record = analyze_url(URLRecord(raw=url, source="manual"))
        return [f["code"] if isinstance(f, dict) else f for f in record.flags]

    for benign in (
        "https://github.com/settings/billing",
        "https://shop.example.com/invoice/8821/pay",
        "https://example.com/account/payment-methods",
        "https://example.com/session/notice",
    ):
        assert "credential_path" not in flags(benign), benign

    for phishing in (
        "https://example.com/account/login",
        "https://paypal.com/webscr?cmd=_login-run",
        "https://x.co/wp-content/login/verify.php",
        "https://example.com/unlock/password",
    ):
        assert "credential_path" in flags(phishing), phishing
