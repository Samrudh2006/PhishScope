#!/usr/bin/env python3
"""A file git calls clean can still differ from the blob git holds.

Git decides whether a path needs hashing from its stat cache: same size, same mtime,
same ctime, and it answers "unmodified" without reading the file. An edit that lands
inside the same second, on a file whose length did not change, can therefore be
committed while the commit carries the old content. The commit message describes work
the commit does not contain, and the working tree - the one place the omission would
be visible - shows the right thing.

That happened in a sibling repository on the same night: a guard floor moved in a
script, `git add -A` reported nothing to add, and the pushed commit ran 14 guards
against a floor of 13.

This hashes every tracked file itself and compares it with the blob id in the index.
A mismatch is a file whose content is not what git would commit, whatever git says.

    python3 scripts/check_worktree_matches_index.py
    python3 scripts/check_worktree_matches_index.py --quiet
"""

from __future__ import annotations

import argparse
import hashlib
import os
import subprocess
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def _blob_id(data: bytes) -> str:
    """The id git would give these bytes: sha1 of the header and the content."""
    return hashlib.sha1(b"blob %d\x00" % len(data) + data).hexdigest()


def _index_entries() -> list[tuple[str, str, str]]:
    """(mode, blob id, path) for every tracked file."""
    out = subprocess.run(["git", "-C", ROOT, "ls-files", "-s"], capture_output=True, text=True)
    if out.returncode != 0:
        return []
    entries = []
    for line in out.stdout.splitlines():
        parts = line.split("\t", 1)
        if len(parts) != 2:
            continue
        meta, path = parts
        fields = meta.split()
        if len(fields) != 3:
            continue
        mode, blob, _stage = fields
        if mode == "160000":  # a submodule commit, not a file
            continue
        entries.append((mode, blob, path))
    return entries


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--quiet", action="store_true")
    args = parser.parse_args()

    entries = _index_entries()
    if not entries:
        print("FAIL no tracked files: not a git checkout?", file=sys.stderr)
        return 1

    problems: list[str] = []
    for _mode, blob, path in entries:
        full = os.path.join(ROOT, path)
        if not os.path.exists(full):
            problems.append("%s is in the index and not on disk" % path)
            continue
        with open(full, "rb") as handle:
            data = handle.read()
        if _blob_id(data) != blob:
            problems.append("%s differs from the blob in the index (index %s, content %s): git's "
                            "stat cache would skip it" % (path, blob[:10], _blob_id(data)[:10]))

    if problems:
        for problem in problems[:12]:
            print("FAIL " + problem, file=sys.stderr)
        if len(problems) > 12:
            print("     and %d more" % (len(problems) - 12), file=sys.stderr)
        print("\n%d tracked file(s) do not match the index; stage them before committing"
              % len(problems), file=sys.stderr)
        return 1
    if not args.quiet:
        print("ok  %d tracked files hash to the blob the index holds" % len(entries))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
