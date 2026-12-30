#!/usr/bin/env python3
"""Fail when a build artefact is tracked by git.

The fault this exists for: phishscope.egg-info was committed and pip install -e . rewrote it,
so check_staged failed in CI before the first guard ran; then build/lib/phishscope was found
committed as well, 26 files of a copy of the package, which python -m build rewrites on every
release. Both are the same mistake - output of a build, kept as source - and both were found
one at a time, by a failure each.

Removing the files fixes the instance. This check is for the class: the tree may not track
anything under a directory a build tool owns. It reads the index rather than the working tree,
because an untracked build directory is normal and ignored, and a tracked one is the defect.

    python3 scripts/check_no_build_output.py
"""

from __future__ import annotations

import argparse
import os
import subprocess
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
# Directories that a build or an install owns. Anything tracked under one of these is output
# being kept as source, and it will be rewritten by whoever runs the tool next.
OWNED = ("build/", "dist/", ".eggs/")
OWNED_SUFFIX = (".egg-info/",)


def tracked(repo: str = ROOT) -> list[str]:
    out = subprocess.run(["git", "-C", repo, "ls-files", "-z"], capture_output=True, text=True)
    if out.returncode != 0:
        raise SystemExit("git ls-files failed: " + out.stderr.strip())
    return [p for p in out.stdout.split("\0") if p]


def main(argv=None) -> int:
    parser = argparse.ArgumentParser()
    # --repo exists so a failure case can build a throwaway repository with one tracked build
    # file in it, rather than staging into this one: an index restored wrong leaves a checkout
    # that looks clean and is not.
    parser.add_argument("--repo", default=ROOT)
    args = parser.parse_args(argv)
    paths = tracked(args.repo)
    bad = [p for p in paths
           if p.startswith(OWNED) or any(part in p for part in OWNED_SUFFIX)]
    if bad:
        print("%d tracked path(s) are build output, which a build rewrites:" % len(bad))
        for path in bad[:10]:
            print("  " + path)
        if len(bad) > 10:
            print("  ... and %d more" % (len(bad) - 10))
        print("Untrack them and ignore the directory; the files are output, not source.")
        return 1
    print("no build output is tracked: %d tracked path(s) examined, 0 under a build directory"
          % len(paths))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
