#!/usr/bin/env python3
"""Stamp the deployed page with the commit it was built from.

The whole morning was spent arguing about which build a page was: an audit measured a deploy two
commits old, a fix looked missing that had shipped, and a finding was retracted twice. Cache
busting helps a human and nothing else - a checker fetching a URL cannot tell what it got.

So the served site now carries docs/build.json, published as /build.json:

  {"commit": "<the commit whose tree this page came from>", "page_sha256": "<sha of index.html>",
   "generated": "<when>", "files": {...}}

The three keys are the standard every page in the fleet now uses - commit, generated, files - so
one reader can ask any of them "which build is this" and get an answer in the same shape.

Run it AFTER the commit that changes the page, then commit build.json on its own. That order is
what makes it true: the stamp names a commit that already exists and hashes the page exactly as
that commit left it. A checker fetches /build.json, compares page_sha256 against the HTML it
received, and knows in one line whether it is looking at the current build.

    python3 scripts/stamp_build.py
    git add docs/build.json && git commit -m "Stamp the build"

tests/test_build_stamp.py fails when docs/index.html changes without a re-stamp, so the file
cannot quietly go stale.
"""

from __future__ import annotations

import hashlib
import json
import os
import subprocess
from datetime import datetime, timezone

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PAGES = ("docs/index.html", "docs/facts.html", "docs/console.html")


def sha256(path: str) -> str:
    with open(path, "rb") as fh:
        return hashlib.sha256(fh.read()).hexdigest()


def page_commit() -> str:
    """The last commit that changed one of the published pages, not the commit at the tip.

    The stamp used to name HEAD, which meant it went stale the moment anything else was
    committed and then read as "the deploy is 41 commits behind" when the pages had not moved at
    all. Naming the commit the pages came from is the claim a reader can check: the hashes beside
    it are that commit's bytes.
    """
    shallow = subprocess.run(["git", "-C", ROOT, "rev-parse", "--is-shallow-repository"],
                             capture_output=True, text=True).stdout.strip()
    if shallow == "true":
        # In a truncated clone, `git log -- pages` stops at the boundary and returns the oldest
        # commit the clone has, which is a plausible commit and the wrong one. The stamp is a
        # claim about history, so a checkout that cannot see the history has to refuse rather
        # than answer with what it can see.
        raise SystemExit("this clone is shallow, so the last commit that changed a page cannot be "
                         "told apart from the clone boundary: run git fetch --unshallow, or stamp "
                         "from a full clone")
    result = subprocess.run(["git", "-C", ROOT, "log", "-1", "--format=%H", "--"] + list(PAGES),
                            capture_output=True, text=True)
    if result.returncode != 0:
        raise SystemExit("git log failed: " + result.stderr.strip())
    commit = result.stdout.strip()
    if commit:
        return commit
    head = subprocess.run(["git", "-C", ROOT, "rev-parse", "HEAD"],
                          capture_output=True, text=True)
    if head.returncode != 0:
        raise SystemExit("git rev-parse HEAD failed: " + head.stderr.strip())
    return head.stdout.strip()


def main() -> int:
    commit = page_commit()
    stamp = {
        "commit": commit,
        "short": commit[:7],
        "page_sha256": sha256(os.path.join(ROOT, "docs/index.html")),
        "generated": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "files": {name: sha256(os.path.join(ROOT, name)) for name in PAGES
                  if os.path.exists(os.path.join(ROOT, name))},
        "how": "python3 scripts/stamp_build.py, run after the commit that changed the page",
        # The field a reader needs and did not have: this names the last commit that changed
        # these pages, not the commit at the tip. A site whose pages have not moved keeps its
        # stamp while the branch moves on, which is correct and reads as stale unless the file
        # says so. The pages themselves are checked against these hashes by check_live.
        "means": ("the last commit that changed these pages; a branch that has moved without "
                  "changing them keeps this stamp, so it is older than the tip by design"),
    }
    out = os.path.join(ROOT, "docs", "build.json")
    with open(out, "w", encoding="utf-8") as fh:
        json.dump(stamp, fh, indent=2)
        fh.write("\n")
    print("stamped docs/build.json: commit %s, page_sha256 %s" % (stamp["short"], stamp["page_sha256"][:12]))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
