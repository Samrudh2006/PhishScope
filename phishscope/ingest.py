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


class PostRefused(Exception):
    """The queue answered, and the answer was no."""

    def __init__(self, status: int, detail: str):
        super().__init__("HTTP %d %s" % (status, detail))
        self.status = status
        self.detail = detail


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
        with urllib.request.urlopen(request, timeout=timeout) as response:
            return response.status, json.loads(response.read() or b"{}")
    except urllib.error.HTTPError as exc:
        raw = exc.read() or b""
        try:
            payload = json.loads(raw)
        except ValueError:
            payload = {"detail": raw.decode("utf-8", "replace")[:400]}
        raise PostRefused(exc.code, payload.get("detail") or "no reason given") from exc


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
        _, body = post(url, token, envelope, timeout=timeout)
    except PostRefused as exc:
        print("phishscope: the case queue refused this message: HTTP %d %s"
              % (exc.status, exc.detail), file=sys.stderr)
        return REFUSED
    except (urllib.error.URLError, OSError, ValueError) as exc:
        print("phishscope: could not reach the case queue at %s (%s)" % (url, exc),
              file=sys.stderr)
        return UNREACHABLE
    case = body.get("case_id")
    if body.get("duplicate"):
        print("already in the queue: case %s (this alert id was posted before)" % case)
    else:
        print("posted to the queue: case %s" % case)
    return 0
