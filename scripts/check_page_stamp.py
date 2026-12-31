"""Refuse a commit that changes a published page without changing its stamp.

The stamp problem this replaces was an ordering problem: docs/build.json names the
commit the pages came from, so it cannot name the commit that is being made, and for a
change to docs/index.html there was no order that passed the gate - the page commit
failed the stamp test, and the stamp commit could only follow the page commit. The way
out was an amend, which is a history rewrite on a public repository.

The fix is to stop making the stamp describe a future commit. It describes the pages,
by content hash, in a `files` map; a hash of the page is computable before the commit
and does not depend on it. Then page and stamp land in ONE commit by rule rather than
by sequence, and this guard is the rule: a page whose bytes differ from the stamp's
hash, or a change that carries a page without the stamp beside it, refuses the commit.

The `commit` field keeps its meaning and names the parent content commit - the last
commit that changed a page - never the commit the stamp lives in.

    python3 scripts/check_page_stamp.py

Exit 0 clean, 1 on a defect, 3 when git or the stamp cannot be read, because a check
that cannot see the tree must not report that the tree is fine.
"""

from __future__ import annotations

import hashlib
import json
import os
import subprocess
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PAGES = ("docs/index.html", "docs/facts.html", "docs/console.html")
STAMP = "docs/build.json"


def _sha(path: str) -> str:
    with open(os.path.join(ROOT, path), "rb") as fh:
        return hashlib.sha256(fh.read()).hexdigest()


def _changed() -> set[str] | None:
    """Paths that differ from HEAD, staged or not, or None when git cannot say."""
    out = subprocess.run(["git", "-C", ROOT, "status", "--porcelain", "--untracked-files=no"],
                         capture_output=True, text=True)
    if out.returncode != 0:
        return None
    paths = set()
    for line in out.stdout.splitlines():
        path = line[3:].strip()
        if " -> " in path:
            path = path.split(" -> ")[-1]
        paths.add(path.strip('"'))
    return paths


def main() -> int:
    stamp_path = os.path.join(ROOT, STAMP)
    if not os.path.exists(stamp_path):
        print("check_page_stamp: %s is missing, so no page has a stamp. This is exit 3, "
              "not a pass." % STAMP, file=sys.stderr)
        return 3
    with open(stamp_path, encoding="utf-8") as fh:
        stamp = json.load(fh)

    failures = []
    for page, want in sorted((stamp.get("files") or {}).items()):
        if not os.path.exists(os.path.join(ROOT, page)):
            failures.append("%s is stamped but not in the tree" % page)
            continue
        got = _sha(page)
        if got != want:
            failures.append("%s hashes %s, the stamp says %s: run scripts/stamp_build.py "
                            "and commit %s in the same commit as the page"
                            % (page, got[:12], str(want)[:12], STAMP))

    changed = _changed()
    if changed is None:
        print("check_page_stamp: git could not report the working tree, so whether a page "
              "is committed with its stamp is unverified. This is exit 3, not a pass.",
              file=sys.stderr)
        return 3
    pages_changed = sorted(p for p in PAGES if p in changed)
    if pages_changed and STAMP not in changed:
        failures.append("this commit changes %s without %s: a published page and its stamp "
                        "land together, so run scripts/stamp_build.py first"
                        % (", ".join(pages_changed), STAMP))

    if failures:
        for line in failures:
            print("FAIL " + line, file=sys.stderr)
        return 1
    stamped = len(stamp.get("files") or {})
    print("check_page_stamp: %d published pages match the stamp, and none of the %d changed "
          "paths carries a page alone" % (stamped, len(changed)))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
