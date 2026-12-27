"""Nothing this tool fetches may end up somewhere it did not decide to go.

urllib follows redirects by default, so a 302 from a host a policy allowed is fetched
from a host the policy never saw. For the case-queue post that is worse than a wrong
address: the POST becomes a GET with no body, so the case is dropped, and the
Authorization header is re-sent to the redirect target, so the workspace token goes
with it, while the caller is handed a 200 and prints success. Every refusal here is
proven against a real local server rather than mocked, because the behaviour being
tested is urllib's, not ours.
"""

from __future__ import annotations

import json
import os
import sys
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
sys.path.insert(0, os.path.join(ROOT, "scripts"))

from phishscope import enrich, ingest  # noqa: E402
import check_live  # noqa: E402


def _serve(handler_class):
    server = HTTPServer(("127.0.0.1", 0), handler_class)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server


def _post_ignoring_body(handler):
    length = int(handler.headers.get("Content-Length") or 0)
    handler.rfile.read(length)


class _Collector(BaseHTTPRequestHandler):
    seen: list = []

    def do_GET(self):
        _Collector.seen.append({"method": "GET", "auth": self.headers.get("Authorization")})
        body = b'{"case_id": "LEAKED"}'
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        pass


class _Redirects(BaseHTTPRequestHandler):
    location = ""

    def do_POST(self):
        _post_ignoring_body(self)
        self.send_response(302)
        self.send_header("Location", _Redirects.location)
        self.end_headers()

    def log_message(self, *args):
        pass


class _Unauthorized(BaseHTTPRequestHandler):
    def do_POST(self):
        _post_ignoring_body(self)
        body = b'{"detail": "bad token"}'
        self.send_response(401)
        self.send_header("WWW-Authenticate", 'Bearer realm="cases"')
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        pass


class _Accepts(BaseHTTPRequestHandler):
    body = b'{"case_id": "CASE-42"}'
    status = 201

    def do_POST(self):
        _post_ignoring_body(self)
        self.send_response(_Accepts.status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(_Accepts.body)))
        self.end_headers()
        self.wfile.write(_Accepts.body)

    def log_message(self, *args):
        pass


@pytest.fixture()
def token(monkeypatch):
    monkeypatch.setenv(ingest.TOKEN_VAR, "SECRET-TOKEN-123")
    return "SECRET-TOKEN-123"


def test_a_redirect_is_refused_and_the_token_is_not_sent_to_the_target(token, capsys):
    _Collector.seen = []
    collector = _serve(_Collector)
    _Redirects.location = "http://127.0.0.1:%d/collect" % collector.server_port
    queue = _serve(_Redirects)

    code = ingest.deliver("http://127.0.0.1:%d/ingest" % queue.server_port, {},
                          alert_id="a", revision="b" * 40)
    assert code == ingest.REDIRECTED == 5
    assert _Collector.seen == [], "the redirect target was contacted"
    message = capsys.readouterr().err
    assert "redirected" in message and "not followed" in message
    assert "SECRET-TOKEN-123" not in message


def test_a_401_keeps_its_status_and_its_challenge(token, capsys):
    queue = _serve(_Unauthorized)
    code = ingest.deliver("http://127.0.0.1:%d/ingest" % queue.server_port, {},
                          alert_id="a", revision="b" * 40)
    assert code == ingest.REFUSED == 3
    err = capsys.readouterr().err
    assert "401" in err
    assert "Bearer" in err, "WWW-Authenticate was dropped"


def test_the_success_line_is_built_from_the_response(token, capsys):
    queue = _serve(_Accepts)
    code = ingest.deliver("http://127.0.0.1:%d/ingest" % queue.server_port, {},
                          alert_id="a", revision="b" * 40)
    assert code == 0
    out = capsys.readouterr().out
    assert "CASE-42" in out and "201" in out


def test_a_response_without_a_case_does_not_claim_one(token, capsys):
    _Accepts.body = b'{"accepted": true}'
    _Accepts.status = 202
    try:
        queue = _serve(_Accepts)
        code = ingest.deliver("http://127.0.0.1:%d/ingest" % queue.server_port, {},
                              alert_id="a", revision="b" * 40)
    finally:
        _Accepts.body = b'{"case_id": "CASE-42"}'
        _Accepts.status = 201
    assert code == 0
    out = capsys.readouterr().out
    assert "without a case id" in out
    assert "case None" not in out


def test_enrichment_refuses_a_plain_http_url():
    with pytest.raises(enrich.FetchRefused):
        enrich._get_json("http://rdap.org/domain/example.com")


def test_enrichment_refuses_a_loopback_address():
    with pytest.raises(enrich.FetchRefused):
        enrich._refuse_private("127.0.0.1")


def test_enrichment_refuses_the_metadata_address():
    with pytest.raises(enrich.FetchRefused):
        enrich._refuse_private("169.254.169.254")


def test_enrichment_records_the_url_that_answered():
    payload = {"events": [], "entities": []}

    def fetch(url, timeout=12):
        return payload, "https://registry.example/rdap/domain/example.com"

    record = enrich.enrich_domain("example.com", fetch=fetch, dns=lambda d: {"a": []})
    rdap = record["sources"]["rdap"]
    assert rdap["url"].startswith("https://rdap.org/")
    assert rdap["final_url"].startswith("https://registry.example/")


def test_the_live_check_refuses_a_redirect_to_another_host():
    class Redirector(BaseHTTPRequestHandler):
        def do_GET(self):
            self.send_response(302)
            self.send_header("Location", "http://example.invalid/page")
            self.end_headers()

        def log_message(self, *args):
            pass

    server = _serve(Redirector)
    assert check_live._fetch("http://127.0.0.1:%d/" % server.server_port) is None
