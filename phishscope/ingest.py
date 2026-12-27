"""Post a finished analysis to a case queue, when someone asks for it.

Nothing here runs unless the scan was started with --post, so a normal scan never touches
the network. The workspace token comes from an environment variable, never from the command
line, so it does not land in a shell history or a process list, and nothing in this module
prints it.

A refused post is not swallowed: the exit code says the message did not reach the queue and
the queue's own reason is printed, because a verdict missing from a queue has to be visible
in whatever ran the engine.
"""
from __future__ import annotations

import hashlib
import json
import os
import subprocess
import sys
import urllib.error
import urllib.request

ENGINE = "phishscope"
TOKEN_VAR = "PHISHSCOPE_INGEST_TOKEN"
REVISION_VAR = "PHISHSCOPE_REVISION"

REFUSED = 3
UNREACHABLE = 4
REDIRECTED = 5


class RedirectRefused(Exception):
    """The queue answered with a redirect, which is not a delivery.

    urllib follows redirects by default, and following one here is worse than a wrong
    address: the POST becomes a GET with no body, so the case is dropped, and the
    Authorization header is re-sent to whatever host the redirect names, so the
    workspace token goes with it. The caller then sees a 200 and reports success.
    A redirect is refused instead, and named in the output.
    """

    def __init__(self, status: int, location: str):
        super().__init__("HTTP %d -> %s" % (status, location))
        self.status = status
        self.location = location


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise RedirectRefused(code, newurl)


OPENER = urllib.request.build_opener(_NoRedirect)


class PostRefused(Exception):
    """The queue answered, and the answer was no."""

    def __init__(self, status: int, detail: str, headers=None):
        super().__init__("HTTP %d %s" % (status, detail))
        self.status = status
        self.detail = detail
        # A 401 without its WWW-Authenticate tells an operator less than the queue did:
        # that header is what distinguishes a wrong token from a wrong address.
        self.headers = dict(headers or {})


def message_alert_id(raw: bytes) -> str:
    """The engine's own id for this message: a hash of the bytes it read."""
    return "%s-%s" % (ENGINE, hashlib.sha256(raw).hexdigest()[:16])


def engine_revision(explicit: str = "") -> str:
    """The 40-hex commit that produced the report.

    An explicit value wins, then the environment, then the checkout this package was
    imported from. A wheel has no git, so there the value has to be given.
    """
    for value in (explicit, os.environ.get(REVISION_VAR, "")):
        cleaned = (value or "").strip().lower()
        if cleaned:
            if len(cleaned) != 40 or any(char not in "0123456789abcdef" for char in cleaned):
                raise ValueError("%s is not a 40-character commit hash" % value)
            return cleaned
    root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    try:
        done = subprocess.run(["git", "-C", root, "rev-parse", "HEAD"], capture_output=True,
                              text=True, timeout=5, env={"PATH": os.defpath})
    except (OSError, subprocess.SubprocessError):
        done = None
    cleaned = (done.stdout.strip().lower() if done is not None and done.returncode == 0 else "")
    if len(cleaned) == 40 and all(char in "0123456789abcdef" for char in cleaned):
        return cleaned
    raise ValueError("this build does not know the commit that produced it: pass "
                     "--post-revision or set %s" % REVISION_VAR)


def token_from_env(name: str) -> str:
    token = (os.environ.get(name) or "").strip()
    if not token:
        raise ValueError("no workspace token: set %s in the environment" % name)
    return token


def post(url: str, token: str, envelope: dict, timeout: float = 20.0):
    body = json.dumps(envelope).encode("utf-8")
    request = urllib.request.Request(url, data=body, method="POST", headers={
        "Content-Type": "application/json",
        "Authorization": "Bearer " + token,
    })
    try:
        with OPENER.open(request, timeout=timeout) as response:
            return response.status, json.loads(response.read() or b"{}")
    except RedirectRefused:
        raise
    except urllib.error.HTTPError as exc:
        raw = exc.read() or b""
        try:
            payload = json.loads(raw)
        except ValueError:
            payload = {"detail": raw.decode("utf-8", "replace")[:400]}
        raise PostRefused(exc.code, payload.get("detail") or "no reason given",
                          headers=getattr(exc, "headers", None)) from exc


def deliver(url: str, report: dict, *, alert_id: str, revision: str, title: str = "",
            token_var: str = TOKEN_VAR, timeout: float = 20.0) -> int:
    try:
        token = token_from_env(token_var)
    except ValueError as exc:
        print("phishscope: %s" % exc, file=sys.stderr)
        return 2
    envelope = {"engine": ENGINE, "alert_id": alert_id, "revision": revision, "report": report}
    if title:
        envelope["title"] = title
    try:
        status, body = post(url, token, envelope, timeout=timeout)
    except RedirectRefused as exc:
        print("phishscope: the case queue redirected to %s (HTTP %d) and the redirect was not "
              "followed: nothing was delivered, and the token was not sent there"
              % (exc.location, exc.status), file=sys.stderr)
        return REDIRECTED
    except PostRefused as exc:
        challenge = exc.headers.get("WWW-Authenticate") or exc.headers.get("Www-Authenticate")
        print("phishscope: the case queue refused this message: HTTP %d %s"
              % (exc.status, exc.detail), file=sys.stderr)
        if challenge:
            print("phishscope: the queue asked for authentication: %s" % challenge, file=sys.stderr)
        return REFUSED
    except (urllib.error.URLError, OSError, ValueError) as exc:
        print("phishscope: could not reach the case queue at %s (%s)" % (url, exc),
              file=sys.stderr)
        return UNREACHABLE
    # The line describes what the queue returned, not what was sent: "posted: case X"
    # for a response carrying no case was a sentence about something that did not
    # happen, which is how a dropped POST reported success.
    case = body.get("case_id")
    if body.get("duplicate"):
        print("already in the queue: case %s (this alert id was posted before)" % case)
    elif case:
        print("posted to the queue: case %s (HTTP %d)" % (case, status))
    elif body:
        print("posted, and the queue answered HTTP %d without a case id: %s"
              % (status, json.dumps(body)[:200]))
    else:
        print("posted, and the queue answered HTTP %d with an empty body: no case id" % status)
    return 0
