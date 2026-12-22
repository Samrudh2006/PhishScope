"""Regressions for the rules that misfired on ordinary mailing-list mail.

Each case is a message shape that appears in real 2024-2026 list traffic and
used to score as phishing evidence. The fix for each was in the rule, not the
threshold, so these assert on the finding, not on the score.
"""

from __future__ import annotations

from phishscope.analyzer import analyze_bytes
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
