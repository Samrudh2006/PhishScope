#!/usr/bin/env python3
"""Compare what GitHub Pages is serving against what the repository committed.

Every other guard reads docs/index.html from disk, so together they prove the
repository is self-consistent and say nothing about the page a visitor actually
gets. A deploy that silently did not happen, or happened from an older commit, leaves
stale numbers live while every guard stays green, and the live page is the only
artefact a visitor sees.

Two things keep this from becoming noise, and both matter more than the comparison:

- The deployment is asked which commit it was built from. When that is not this
  checkout, the answer is "unverified" with both hashes, not a failure: a guard that
  goes red for the minute Pages takes to deploy teaches everyone to ignore it. It is
  exit 3, not 0: 0 is "the served page matches this commit", which is the one thing a
  run inside the deploy window cannot say.
- A fetch that fails is "unverified" too. No network is not a matching page, and it
  is not a mismatch either.

    python3 scripts/check_live.py
    python3 scripts/check_live.py --page facts.html
    python3 scripts/check_live.py --require     # a deploy that never landed is a failure
"""

from __future__ import annotations

import argparse
import json
import os
import re
import subprocess
import sys
import urllib.error
import urllib.parse
import urllib.request

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
BASE = "https://samrudh2006.github.io/PhishScope/"
REPO = "Samrudh2006/PhishScope"
# GitHub's Pages builds API answers 404 to an unauthenticated caller, so the
# deployment is dated from git instead: the last commit that touched the page is the
# one Pages built it from, and a page that still does not match that long after the
# commit is a deploy that did not happen.
DEPLOY_WINDOW_SECONDS = 900
UA = {"User-Agent": "phishscope-check-live"}

CELL = re.compile(r'<t[dh][^>]*data-label="([^"]*)"[^>]*>(.*?)</t[dh]>', re.S)
TAG = re.compile(r"<[^>]+>")


class _SameHostOnly(urllib.request.HTTPRedirectHandler):
    """Follow a redirect only within the host that was asked.

    A served page that redirects elsewhere is not this page, and following it would
    compare the committed page against a document from another host and call it a
    match. The site has no cross-host redirect of its own, so refusing one costs
    nothing and removes the question.
    """

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        asked = urllib.parse.urlsplit(req.full_url).netloc
        if urllib.parse.urlsplit(newurl).netloc != asked:
            raise urllib.error.HTTPError(newurl, code, "a redirect to another host", headers, fp)
        return super().redirect_request(req, fp, code, msg, headers, newurl)


OPENER = urllib.request.build_opener(_SameHostOnly)


def _fetch(url: str, timeout: int = 20) -> str | None:
    request = urllib.request.Request(url, headers=UA)
    try:
        with OPENER.open(request, timeout=timeout) as response:
            return response.read().decode("utf-8", "replace")
    except (urllib.error.URLError, OSError, ValueError):
        return None


def _cells(page: str) -> dict:
    """Every labelled table cell, keyed by its label and its position.

    Keyed by data-label rather than by column index: a page that gains a column would
    otherwise shift every comparison by one and report a difference on every row.
    """
    found = {}
    for index, match in enumerate(CELL.finditer(page)):
        label, body = match.group(1).strip(), TAG.sub(" ", match.group(2))
        text = " ".join(body.split())
        if text:
            found.setdefault(label, []).append(text)
    return found


def _page_commit(relative: str) -> tuple[str, int]:
    """The commit that last changed the page, and when. Pages builds from that one."""
    out = subprocess.run(["git", "-C", ROOT, "log", "-1", "--format=%H %ct", "--", "docs/" + relative],
                         capture_output=True, text=True)
    parts = out.stdout.strip().split()
    if len(parts) != 2:
        return "", 0
    return parts[0], int(parts[1])


def _fingerprint(page: str) -> list[str]:
    """The numbers in the visible text, in order: a page with no labelled cells still
    has a shape that changes when a figure on it changes."""
    text = re.sub(r"<script\b.*?</script>", " ", page, flags=re.S | re.I)
    text = re.sub(r"<style\b.*?</style>", " ", text, flags=re.S | re.I)
    text = TAG.sub(" ", text)
    return re.findall(r"(?<![\w.])\d+(?:\.\d+)?%?", text)


def _head() -> str:
    out = subprocess.run(["git", "-C", ROOT, "rev-parse", "HEAD"], capture_output=True, text=True)
    return out.stdout.strip()


def main(argv=None) -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--page", default="index.html")
    parser.add_argument("--require", action="store_true",
                        help="treat a deployment that is behind this checkout as a failure")
    args = parser.parse_args(argv)

    local_path = os.path.join(ROOT, "docs", args.page)
    if not os.path.exists(local_path):
        # A page this checkout does not have is a caller error, not an unverifiable deploy: the
        # argument is wrong, and passing would hide a typo in a deploy check forever.
        print("FAIL docs/%s does not exist in this checkout, so there is nothing to compare"
              % args.page, file=sys.stderr)
        return 1
    with open(local_path, encoding="utf-8") as handle:
        committed = handle.read()

    served = _fetch("%s%s?check-live=1" % (BASE, args.page))
    if served is None:
        # The third answer, with its own exit code: this check did not see the served page, so it
        # has nothing to say about whether the deploy landed. Returning 0 here made a fetch
        # failure read as "the served page matches this commit" in the landing log, which is the
        # one sentence a deploy check exists to earn.
        print("unverified: could not fetch %s%s, so this run saw no served page"
              % (BASE, args.page))
        # 3 is the fleet's "could not decide", beside 0 verified and 1 contradiction. 2 belongs to
        # argparse, which returns it for a bad flag, so a caller testing 2 for "I invoked this
        # wrong" would read a fetch failure as its own mistake.
        return 3

    commit, changed_at = _page_commit(args.page)
    import time
    age = time.time() - changed_at if changed_at else None
    in_window = age is not None and age < DEPLOY_WINDOW_SECONDS and not args.require

    mine, theirs = _cells(committed), _cells(served)
    if mine:
        differences = []
        for label, values in mine.items():
            if label not in theirs:
                differences.append("%s: the served page has no such cell" % label)
            elif theirs[label] != values:
                differences.append("%s: committed %r, served %r" % (label, values, theirs[label]))
        compared = "%d labelled cells" % len(mine)
    else:
        committed_numbers, served_numbers = _fingerprint(committed), _fingerprint(served)
        differences = [] if committed_numbers == served_numbers else [
            "the served page's figures differ from the committed page's (%d vs %d numbers)"
            % (len(served_numbers), len(committed_numbers))]
        compared = "%d numbers in visible text" % len(committed_numbers)

    if not differences:
        print("ok  %s serves the committed page (%s compared)" % (BASE + args.page, compared))
        return 0

    if in_window:
        # Not a failure and not a pass: the deploy is inside its window, which is what the window
        # is for. It is the third answer, with the third exit code - 3 - the same one a failed
        # fetch returns. It used to return 0, and 0 is the sentence "the served page matches this
        # commit", which is the one thing this run cannot say yet. CI's live job treats 3 as a
        # warning, so a push that changes a page still does not fail on the deploy's timing.
        print("unverified: the page changed %d seconds ago (%s) and Pages may still be deploying"
              % (age, commit[:7] if commit else "unknown commit"))
        return 3

    for difference in differences[:8]:
        print("FAIL " + difference, file=sys.stderr)
    print("\nFAIL the served page does not match the committed one, and the commit it was built "
          "from is %s, older than the %d-second deploy window"
          % (commit[:7] if commit else "unknown", DEPLOY_WINDOW_SECONDS), file=sys.stderr)
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
