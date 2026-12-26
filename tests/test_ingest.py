"""Posting a finished analysis to a case queue, and what the command does when refused.

Each test runs the real command against a real local HTTP server, so what is asserted is the
process's exit code and its output. The token is set in the environment, as a user would,
and the tests check it appears in neither stream.
"""
from __future__ import annotations

import contextlib
import io
import json
import os
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from phishscope.cli import main

TOKEN = "soc_ing_test-token-not-a-real-one"
REVISION = "c" * 40
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SAMPLE = os.path.join(ROOT, "phishscope", "demo", "phish-demo.eml")


class Recorder:
    def __init__(self, status=201, body=None):
        self.status = status
        self.body = body if body is not None else {"case_id": "case-1", "duplicate": False}
        self.requests = []
        recorder = self

        class Handler(BaseHTTPRequestHandler):
            def do_POST(self):
                length = int(self.headers.get("content-length") or 0)
                recorder.requests.append({
                    "authorization": self.headers.get("authorization"),
                    "body": json.loads(self.rfile.read(length) or b"{}"),
                })
                payload = json.dumps(recorder.body).encode()
                self.send_response(recorder.status)
                self.send_header("content-type", "application/json")
                self.send_header("content-length", str(len(payload)))
                self.end_headers()
                self.wfile.write(payload)

            def log_message(self, *args):
                pass

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.url = "http://127.0.0.1:%d/api/ingest" % self.server.server_address[1]

    def __enter__(self):
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        return self

    def __exit__(self, *exc):
        self.server.shutdown()
        self.server.server_close()


class PostTests(unittest.TestCase):
    def setUp(self):
        self.saved = dict(os.environ)

    def tearDown(self):
        os.environ.clear()
        os.environ.update(self.saved)

    def scan(self, url, *extra):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = main(["scan", SAMPLE, "--format", "json", "--post", url,
                         "--post-revision", REVISION, *extra])
        return code, out.getvalue(), err.getvalue()

    def test_a_message_the_queue_accepts_is_reported_and_exits_zero(self):
        with Recorder(201, {"case_id": "case-1", "duplicate": False}) as queue:
            os.environ["PHISHSCOPE_INGEST_TOKEN"] = TOKEN
            code, out, err = self.scan(queue.url)
        self.assertEqual(code, 0, err)
        self.assertIn("posted to the queue: case case-1", out)
        sent = queue.requests[0]
        self.assertEqual(sent["authorization"], "Bearer " + TOKEN)
        body = sent["body"]
        self.assertEqual(body["engine"], "phishscope")
        self.assertEqual(body["revision"], REVISION)
        self.assertTrue(body["alert_id"].startswith("phishscope-"))
        self.assertTrue(body["title"])
        report = body["report"]
        # The report is the scan's own JSON: the score, the verdict and the findings the
        # case page explains the score from.
        self.assertIsInstance(report["score"], int)
        self.assertTrue(report["verdict"])
        self.assertIsInstance(report["findings"], list)
        self.assertNotIn(TOKEN, out + err)

    def test_a_duplicate_post_says_so_and_does_not_claim_a_new_case(self):
        with Recorder(200, {"case_id": "case-1", "duplicate": True}) as queue:
            os.environ["PHISHSCOPE_INGEST_TOKEN"] = TOKEN
            code, out, err = self.scan(queue.url)
        self.assertEqual(code, 0, err)
        self.assertIn("already in the queue: case case-1", out)
        self.assertNotIn("posted to the queue", out)

    def test_a_refused_post_fails_the_run_and_prints_the_queues_reason(self):
        detail = "A PhishScope alert needs a score and a verdict."
        with Recorder(422, {"detail": detail}) as queue:
            os.environ["PHISHSCOPE_INGEST_TOKEN"] = TOKEN
            code, out, err = self.scan(queue.url)
        self.assertEqual(code, 3, "a refused post has to be visible in the exit code")
        self.assertIn(detail, err)
        self.assertNotIn("posted to the queue", out)
        self.assertNotIn(TOKEN, out + err)

    def test_no_token_means_no_post_and_a_clear_refusal(self):
        os.environ.pop("PHISHSCOPE_INGEST_TOKEN", None)
        with Recorder() as queue:
            code, out, err = self.scan(queue.url)
        self.assertEqual(code, 2)
        self.assertIn("PHISHSCOPE_INGEST_TOKEN", err)
        self.assertEqual(queue.requests, [])

    def test_the_same_message_twice_is_the_same_alert_id(self):
        from phishscope.ingest import message_alert_id
        with open(SAMPLE, "rb") as handle:
            raw = handle.read()
        self.assertEqual(message_alert_id(raw), message_alert_id(raw))
        self.assertNotEqual(message_alert_id(raw), message_alert_id(raw + b"\n"))


if __name__ == "__main__":
    unittest.main()
