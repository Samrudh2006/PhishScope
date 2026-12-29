#!/usr/bin/env python3
"""Stamp the deployed page with the commit it was built from.

The whole morning was spent arguing about which build a page was: an audit measured a deploy two
commits old, a fix looked missing that had shipped, and a finding was retracted twice. Cache
busting helps a human and nothing else - a checker fetching a URL cannot tell what it got.

So the served site now carries docs/build.json, published as /build.json:

  {"commit": "<the commit whose tree this page came from>", "page_sha256": "<sha of index.html>",
   "stamped_at": "<when>", "files": {...}}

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


def head_commit() -> str:
    result = subprocess.run(["git", "-C", ROOT, "rev-parse", "HEAD"], capture_output=True, text=True)
    if result.returncode != 0:
        raise SystemExit("git rev-parse HEAD failed: " + result.stderr.strip())
    return result.stdout.strip()


def main() -> int:
    commit = head_commit()
    stamp = {
        "commit": commit,
        "short": commit[:7],
        "page_sha256": sha256(os.path.join(ROOT, "docs/index.html")),
        "stamped_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "files": {name: sha256(os.path.join(ROOT, name)) for name in PAGES
                  if os.path.exists(os.path.join(ROOT, name))},
        "how": "python3 scripts/stamp_build.py, run after the commit that changed the page",
    }
    out = os.path.join(ROOT, "docs", "build.json")
    with open(out, "w", encoding="utf-8") as fh:
        json.dump(stamp, fh, indent=2)
        fh.write("\n")
    print("stamped docs/build.json: commit %s, page_sha256 %s" % (stamp["short"], stamp["page_sha256"][:12]))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
