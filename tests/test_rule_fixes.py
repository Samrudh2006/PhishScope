"""Regressions for the rules that misfired on ordinary mailing-list mail.

Each case is a message shape that appears in real 2024-2026 list traffic and
used to score as phishing evidence. The fix for each was in the rule, not the
threshold, so these assert on the finding, not on the score.
"""

from __future__ import annotations

import json
import unittest

from phishscope.analyzer import analyze_bytes
from phishscope.scoring import VERDICT_MALICIOUS as MALICIOUS_THRESHOLD
from phishscope.scoring import VERDICT_SUSPICIOUS as SUSPICIOUS_THRESHOLD
from phishscope.urls import looks_like_url


def _codes(raw: bytes) -> set[str]:
    return {finding.code for finding in analyze_bytes(raw, source="test").findings}


def _message(headers: str, body: str) -> bytes:
    return (headers.strip() + "\n\n" + body).encode()


BASE = """From: Ana Ruiz <ana@example.org>
To: users@flink.apache.org
Subject: Re: config question
Date: Tue, 07 May 2024 10:00:00 +0000
Message-ID: <test-1@example.org>
MIME-Version: 1.0
Content-Type: text/html; charset=utf-8"""


def test_config_key_hrefs_are_not_links():
    """Documentation anchors like href="http://auto.commit.interval.ms" are not URLs."""
    assert not looks_like_url("auto.commit.interval.ms")
    assert not looks_like_url("client.id")
    assert not looks_like_url("metrics.scope.jm")
    assert looks_like_url("example.com")
    assert looks_like_url("https://issues.apache.org/jira/browse/FLINK-1")

    raw = _message(BASE, """<html><body><p>Set these in your config:</p>
    <ul>
      <li><a href="http://auto.commit.interval.ms">auto.commit.interval.ms</a></li>
      <li><a href="http://client.id">client.id</a></li>
    </ul></body></html>""")
    analysis = analyze_bytes(raw, source="test")
    assert [u.host for u in analysis.urls] == []


def test_anchor_text_that_is_a_filename_is_not_a_display_mismatch():
    """Markdown-style links show a filename, not a domain; .java is not a TLD."""
    raw = _message(BASE, """<html><body><p>See
    <a href="https://github.com/apache/flink/blob/master/DynamoDbSinkWriter.java">
    dynamodbsinkwriter.java</a> for the writer.</p></body></html>""")
    assert "display_mismatch" not in _codes(raw)


def test_short_concealed_fragments_are_not_hidden_text():
    """A signature fragment in a height:0 wrapper is layout, not concealment."""
    raw = _message(BASE, """<html><body>
    <div style="height:0;overflow:hidden">Best,</div>
    <p>Here is the answer to your question about checkpointing.</p>
    </body></html>""")
    assert "hidden_text" not in _codes(raw)


def test_concealed_sentences_still_scan_for_credential_language():
    """Phishing hides the payload from the reader, not from the filter."""
    raw = _message(BASE, """<html><body>
    <div style="display:none">Please verify your account password to restore access immediately.</div>
    <p>Hello.</p></body></html>""")
    codes = _codes(raw)
    assert "hidden_text" in codes
    assert "credential_request" in codes


def test_provider_image_domains_are_not_brand_lookalikes():
    """Groups/Docs avatars come from googleusercontent.com, which Google owns."""
    raw = _message(BASE, """<html><body><p>See the thread</p>
    <img src="https://ci3.googleusercontent.com/meips/avatar.png" alt="">
    </body></html>""")
    assert "brand_lookalike_host" not in _codes(raw)


def test_plain_http_back_to_the_senders_own_domain_is_not_risk():
    raw = _message("""From: Flink Announce <announce@apache.org>
To: user@apache.org
Subject: [ANNOUNCE] Flink 1.19
Date: Tue, 07 May 2024 10:00:00 +0000
Message-ID: <test-2@apache.org>
Content-Type: text/html; charset=utf-8""",
        """<html><body><p>Read the notes at
        <a href="http://flink.apache.org/news">flink.apache.org</a>.</p></body></html>""")
    assert "no_tls" not in _codes(raw)


def test_list_id_domains_are_a_sender_of_record():
    """A gmail user posting to an Apache list still legitimately links to it."""
    from phishscope.eml import list_domains, parse_email

    raw = _message("""From: Ana Ruiz <ana.ruiz@gmail.com>
To: users@flink.apache.org
List-Id: <users.flink.apache.org>
List-Post: <mailto:users@flink.apache.org>
Subject: Re: checkpointing
Date: Tue, 07 May 2024 10:00:00 +0000
Message-ID: <test-3@gmail.com>
Content-Type: text/html; charset=utf-8""",
        """<html><body><p>See <a href="http://flink.apache.org/docs">the docs</a>
        and please verify your account password.</p></body></html>""")
    parsed = parse_email(raw)
    assert "flink.apache.org" in list_domains(parsed)
    analysis = analyze_bytes(raw, source="test")
    flags = {flag for url in analysis.urls for flag in url.flags}
    assert "no_tls" not in flags, "the list's own http link is not a TLS problem"
    assert "links_off_sender_domain" not in _codes(raw), "the list domain counts as the sender"


def test_list_id_does_not_excuse_a_third_party_domain():
    raw = _message("""From: Ana Ruiz <ana.ruiz@gmail.com>
To: users@flink.apache.org
List-Id: <users.flink.apache.org>
Subject: verify
Date: Tue, 07 May 2024 10:00:00 +0000
Message-ID: <test-4@gmail.com>
Content-Type: text/html; charset=utf-8""",
        """<html><body><p>Please verify your account password at
        <a href="http://flink-docs-secure.top/login">flink.apache.org</a>.</p></body></html>""")
    analysis = analyze_bytes(raw, source="test")
    flags = {flag for url in analysis.urls for flag in url.flags}
    assert "no_tls" in flags, "a third-party http link still loses its TLS credit"
    assert "links_off_sender_domain" in _codes(raw)


class EvidenceRuleTests(unittest.TestCase):
    """A verdict has to rest on evidence an analyst can check.

    The fitted logit's intercept alone scored 37, so a message with no findings
    at all read as "suspicious", and a message whose only finding was an empty
    body scored 54 and read as "malicious". Both are messages nobody can
    quarantine on: a calendar reply, a delivery bounce, a notification whose
    text was stripped.
    """

    def _verdict(self, raw: str):
        analysis = analyze_bytes(raw.encode("utf-8"), source="test")
        return analysis.score, analysis.verdict, [f.code for f in analysis.findings]

    def test_an_empty_message_is_never_malicious(self):
        score, verdict, codes = self._verdict("")
        self.assertNotEqual(verdict, "malicious")
        self.assertLess(score, MALICIOUS_THRESHOLD)
        self.assertIn("empty_body", codes)

    def test_header_only_mail_is_never_malicious(self):
        raw = "From: a@example.com\nTo: b@example.com\nSubject: hi\n\n"
        score, verdict, _ = self._verdict(raw)
        self.assertNotEqual(verdict, "malicious")
        self.assertLess(score, MALICIOUS_THRESHOLD)

    def test_a_body_less_bounce_is_never_malicious(self):
        raw = ("From: MAILER-DAEMON@example.com\nTo: a@example.com\n"
               "Subject: Undelivered Mail Returned to Sender\n"
               "Auto-Submitted: auto-replied\n\n")
        score, verdict, _ = self._verdict(raw)
        self.assertNotEqual(verdict, "malicious")
        self.assertLess(score, MALICIOUS_THRESHOLD)

    def test_a_message_with_no_findings_is_benign(self):
        score, verdict, codes = self._verdict("this is prose, not a message\n")
        self.assertEqual(codes, [])
        self.assertEqual(verdict, "benign")
        self.assertLess(score, SUSPICIOUS_THRESHOLD)

    def test_a_real_phish_still_reaches_malicious(self):
        # The rule must not blunt the tool: a message with actual evidence
        # (failed authentication, a credential form, an off-domain link) still
        # scores where it scored before.
        raw = (
            "From: PayPal Security <security@paypal-verify.example>\n"
            "To: a@example.com\nSubject: Your account is limited\n"
            "Authentication-Results: mx.example; spf=fail smtp.mailfrom=paypal-verify.example; "
            "dkim=none; dmarc=fail header.from=paypal.example\n"
            "Content-Type: text/html\n\n"
            "<html><body><p>Confirm your password immediately or your account is closed.</p>"
            '<form action="http://paypal-verify.example/login" method="post">'
            '<input name="password" type="password"></form></body></html>\n'
        )
        score, verdict, _ = self._verdict(raw)
        self.assertEqual(verdict, "malicious")
        self.assertGreaterEqual(score, MALICIOUS_THRESHOLD)


class ReportClipTests(unittest.TestCase):
    """A long link must not print itself into the human report."""

    RAW = ("From: a@example.com\nTo: b@example.com\nSubject: click\n\n"
           "http://" + "a" * 100000 + ".example/path\n").encode()

    def test_text_report_stays_readable(self):
        from phishscope import report

        analysis = analyze_bytes(self.RAW, source="test")
        text = report.render_text(analysis)
        self.assertLess(len(text), 2000)
        self.assertIn("characters)", text)

    def test_markdown_report_stays_readable(self):
        from phishscope import report

        analysis = analyze_bytes(self.RAW, source="test")
        markdown = report.render_markdown(analysis)
        self.assertLess(len(markdown), 2000)

    def test_json_keeps_the_full_value(self):
        from phishscope import report

        analysis = analyze_bytes(self.RAW, source="test")
        payload = json.loads(report.render_json(analysis))
        longest = max(len(finding["note"]) for finding in payload["findings"])
        self.assertGreater(longest, 100000)
