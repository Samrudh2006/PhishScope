#!/usr/bin/env python3
"""A commit sha on a page has to say which repository it lives in.

The excluded-slice row cited "past the cap at 9b76669a" for weeks. That commit is in
rf-peixoto/phishing_pot and resolves to nothing in this repository, so a reader following the
page hit a dead reference and could not check where the slice's boundary came from. Nothing
caught it: every other check compares numbers, paths or files, and none of them asks whether a
citation resolves anywhere at all.

So this reads every 40-character hex string in the tracked files and sorts it four ways:

* it resolves as a commit in this repository          - fine, a reader can check it here;
* it sits inside a URL                                - fine, it is somebody's link, not a claim
                                                        about this project's data;
* the same line names a repository (owner/name)        - fine, the citation is qualified;
* none of the above                                   - a dead reference, and a failure.

    python3 scripts/check_sha_citations.py
"""

from __future__ import annotations

import os
import re
import subprocess
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SHA = re.compile(r"(?<![0-9a-f])[0-9a-f]{40}(?![0-9a-f])")
# The page cited a short sha, and a short sha is only a citation when the text says so: bare hex
# of seven characters is as likely to be a colour or a hash fragment. These are the two shapes a
# reader meets - inside backticks, or after the word that makes it a commit.
SHORT = re.compile(r"`([0-9a-f]{7,12})`|(?:commit|pinned at|cap at)\s+`?([0-9a-f]{7,12})\b")
# A repository is owner/name. The second segment carries no dot, which is what separates
# "rf-peixoto/phishing_pot" from a path like "docs/index.html" - the distinction matters because
# a path on the same line would otherwise qualify any sha beside it.
REPO = re.compile(r"\b[\w.-]+/[\w-]+\b")
# Data files are not claims: a .eml fixture holds message bodies, and a 40-character hex string
# in one is content somebody mailed, not a citation this project makes.
SKIP = ("tests/fixtures/",)
SKIP_SUFFIX = (".eml",)
WINDOW = 3


def tracked_files() -> list[str]:
    out = subprocess.run(["git", "-C", ROOT, "ls-files"], capture_output=True, text=True)
    return [line for line in out.stdout.splitlines() if line.strip()]


def is_commit(sha: str) -> bool:
    out = subprocess.run(["git", "-C", ROOT, "cat-file", "-e", sha + "^{commit}"],
                         capture_output=True)
    return out.returncode == 0


def main() -> int:
    examined = 0
    problems = []
    for relative in tracked_files():
        path = os.path.join(ROOT, relative)
        try:
            text = open(path, encoding="utf-8").read()
        except (OSError, UnicodeDecodeError):
            continue
        # The prefilter has to look for both shapes: a file whose only citation is a short sha
        # was skipped entirely, which is how the row this guard exists for stayed invisible.
        if not (SHA.search(text) or SHORT.search(text)):
            continue
        if relative.endswith(SKIP_SUFFIX) or relative.startswith(SKIP):
            continue
        for number, line in enumerate(text.splitlines(), 1):
            candidates = [m.group(0) for m in SHA.finditer(line)]
            for m in SHORT.finditer(line):
                short = m.group(1) or m.group(2)
                if short:
                    candidates.append(short)
            for sha in candidates:
                examined += 1
                if is_commit(sha):
                    continue
                at = line.find(sha)
                before = line[:at] if at > 0 else ""
                if re.search(r"https?://\S*$", before) or re.search(r"/[\w.-]+$", before):
                    continue          # part of a URL: somebody else's link, not a bare claim
                # A repository named within a few lines qualifies it: a Python constant and the
                # ref it belongs to sit on consecutive lines, and a JSON object spreads its keys
                # over several. Three lines either way covers both without reaching into the next
                # entry.
                nearby = " ".join(text.splitlines()[max(0, number - 1 - WINDOW):number + WINDOW])
                if REPO.search(nearby.replace(sha, "")):
                    continue          # qualified nearby by owner/name
                problems.append("%s:%d cites %s, which is not a commit in this repository and "
                                "does not say which repository it is" % (relative, number, sha))
    if not examined:
        print("FAIL no commit-shaped string was found in any tracked file: this check examined "
              "nothing, so a pass would describe the pattern rather than the repository")
        return 1
    if problems:
        for problem in problems:
            print("FAIL " + problem)
        return 1
    print("sha citations: %d examined, every one either resolves here, sits inside a URL, or "
          "names its repository" % examined)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
