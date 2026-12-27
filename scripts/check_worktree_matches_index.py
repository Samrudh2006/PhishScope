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

This hashes every tracked file itself and compares it with the blob git holds. A
mismatch is a file whose content is not what git would commit, whatever git says.

The state is reproducible anywhere with `git update-index --assume-unchanged <path>`
and then an edit: git reports the file clean and `git add -A` skips it, which is what a
snapshot restore did by accident in the repository this came from. A same-length edit
with the mtime put back is not that state on Linux - the ctime still changes and git
reports the file modified - so proving the guard against that proves nothing.
tests/test_worktree_guard.py builds a throwaway repository in the real state.

Line endings are normalised to LF on both sides before the comparison, and that is a
deliberate narrowing worth stating: a Windows checkout writes CRLF for a blob that
holds LF, and without the normalisation every such file reads as a local edit - which
is what turned two Windows CI jobs red in a sibling repository on the same night. The
cost is that a change to line endings alone is not caught by this guard. A change to
content is, and that is the lie this exists to catch.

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


def _normalise(data: bytes) -> bytes:
    """CRLF to LF, so a Windows checkout is not read as an edit."""
    return data.replace(b"\r\n", b"\n")


def _blob_id(data: bytes) -> str:
    """The id git would give these bytes: sha1 of the header and the content."""
    return hashlib.sha1(b"blob %d\x00" % len(data) + data).hexdigest()


def _blob_content(blob: str):
    """What git actually holds, so the comparison is content against content."""
    out = subprocess.run(["git", "-C", ROOT, "cat-file", "blob", blob], capture_output=True)
    return out.stdout if out.returncode == 0 else None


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


def main(argv=None) -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--quiet", action="store_true")
    args = parser.parse_args(argv)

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
        stored = _blob_content(blob)
        if stored is None:
            problems.append("%s is in the index but git cannot read blob %s" % (path, blob[:10]))
        elif _normalise(data) != _normalise(stored):
            problems.append("%s differs from the blob in the index (index %s, content %s): git's "
                            "stat cache would skip it"
                            % (path, blob[:10], _blob_id(_normalise(data))[:10]))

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
