"""A credential in a submitted URL must not survive into anything that is written down.

The URLs PhishScope is handed are often the most sensitive string in the message: a
session token in a query parameter, a reset code, a signed link that is itself the
credential. The analyst-facing output shows the host, which is enough to act on.
The JSON payload is built to be copied into a case queue, so it is the one that has
to be safe by default, and the case-queue body is the same string.

Each test here uses a canary and asserts it is absent, because a redaction test that
asserts an absence is only worth anything if it can fail.
"""

from __future__ import annotations

import json
import os

from phishscope.analyzer import analyze_bytes
from phishscope.redact import redact_url

HERE = os.path.dirname(os.path.abspath(__file__))
CANARY = "CANARY7f3a9b2c"
PATH_CANARY = "Zx9Qw8Er7Ty6Ui5Op4"


def _message(url: str) -> bytes:
    return (
        "From: \"PayPal\" <alert@paypa1-secure.example>\n"
        "To: user@example.com\n"
        "Subject: Verify your account now\n"
        "Content-Type: text/html\n\n"
        "<html><body><p>Dear customer, verify your account immediately.</p>\n"
        f'<p><a href="{url}">Verify now</a></p></body></html>\n'
    ).encode()


def _analysis(url: str):
    return analyze_bytes(_message(url))


def test_the_query_value_canary_is_in_no_rendered_output():
    analysis = _analysis(f"https://evil.example/login?token={CANARY}&user=bob")
    from phishscope.report import render_json, render_markdown, render_text

    assert CANARY not in render_text(analysis)
    assert CANARY not in render_markdown(analysis)
    assert CANARY not in render_json(analysis)


def test_the_path_canary_is_in_no_rendered_output():
    analysis = _analysis(f"https://evil.example/reset/{PATH_CANARY}/continue")
    from phishscope.report import render_json, render_markdown, render_text

    assert PATH_CANARY not in render_text(analysis)
    assert PATH_CANARY not in render_markdown(analysis)
    assert PATH_CANARY not in render_json(analysis)


def test_the_payload_says_what_it_redacted():
    from phishscope.report import render_json

    payload = json.loads(render_json(_analysis(f"https://evil.example/login?token={CANARY}&user=bob")))
    counts = payload["url_redactions"]
    assert counts["total"] >= 1
    assert counts["query_values"] == 1
    assert counts["path_segments"] == 0
    # the marker carries the length, so nobody reads the file and believes the
    # capture contained that literal text
    assert f"token=[redacted:{len(CANARY)} chars]" in json.dumps(payload)


def test_a_benign_parameter_survives():
    """A later tightening must not eat the whole query: the shape is what an analyst uses."""
    from phishscope.report import render_json

    payload = json.loads(render_json(_analysis(f"https://evil.example/login?token={CANARY}&user=bob&id=42")))
    url = payload["urls"][0]["url"]
    assert "user=bob" in url
    assert "id=42" in url
    assert CANARY not in url


def test_the_raw_flag_gives_the_string_back():
    from phishscope.report import render_json

    analysis = _analysis(f"https://evil.example/login?token={CANARY}&user=bob")
    assert CANARY in render_json(analysis, raw_urls=True)


def test_the_case_queue_body_is_the_redacted_payload(monkeypatch, tmp_path):
    """What reaches a queue cannot be more revealing than what was printed."""
    from phishscope import cli

    captured = {}

    def fake_deliver(url, payload, **kwargs):
        captured["url"] = url
        captured["payload"] = payload
        return 0

    monkeypatch.setattr(cli.ingest, "deliver", fake_deliver)
    sample = tmp_path / "canary.eml"
    sample.write_bytes(_message(f"https://evil.example/login?token={CANARY}&user=bob"))

    parser = cli.build_parser()
    args = parser.parse_args(["scan", str(sample), "--format", "json",
                              "--post", "https://queue.example/ingest"])
    assert cli._cmd_scan(args) == 0
    assert captured["url"] == "https://queue.example/ingest"
    body = json.dumps(captured["payload"])
    assert CANARY not in body
    assert "user=bob" in body
    assert captured["payload"]["url_redactions"]["total"] >= 1


def test_redaction_rules_by_example():
    cases = {
        "https://evil.example/login?token=abcdef123&user=bob":
            "https://evil.example/login?token=[redacted:9 chars]&user=bob",
        "https://evil.example/x?X-Amz-Signature=deadbeefcafe&key=short":
            "https://evil.example/x?X-Amz-Signature=[redacted:12 chars]&key=[redacted:5 chars]",
        "https://user:hunter2@evil.example/x": "https://[redacted:12 chars]@evil.example/x",
        "https://shop.example/item?zipcode=560001": "https://shop.example/item?zipcode=560001",
        "https://evil.example/10-best-laptops-2026": "https://evil.example/10-best-laptops-2026",
    }
    for given, expected in cases.items():
        assert redact_url(given)[0] == expected
