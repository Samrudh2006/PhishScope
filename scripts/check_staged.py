#!/usr/bin/env python3
"""Fail when a commit intends to change a file that git will not actually stage.

The trap this exists for, seen twice tonight in two different repositories: after a sandbox
restart a restored file keeps an older mtime, so git's stat cache calls it unchanged. `git add`
skips it silently, `git status` reports a clean tree, and the commit ships without the edit. One
lane pushed a page still carrying yesterday's measurement stamp that way; another had `git add`
skip `index.html` because the edit happened to be the same byte length.

    python3 scripts/check_staged.py --intends docs.html figures.json
    python3 scripts/check_staged.py --intends-all      # every file the generators touched

It fails when a file the commit intends to change has the same blob hash as HEAD, and when a
file that differs from HEAD is not staged. Nothing here guesses: a file is either staged with a
different blob or it is not, and `git hash-object` reads the working tree rather than the index.

Run it before `git commit`, not after. `touch` the files first if it reports a skip - the touch
is what makes git look at them again.

Fixes in this copy, each one found in a real repository after the previous copy shipped:

1. A staged deletion failed. A path HEAD has, the index has dropped and the working tree no
   longer carries is a normal commit deleting a file; the old code reported "does not exist in
   the working tree" and made every deletion impossible to commit through the hook.
2. Bare mode raised IndexError on a path staged for deletion, because `git ls-files -s -- <path>`
   prints nothing for it and `.split()[1]` was unguarded. It is now reported, not crashed on.
3. git quotes non-ASCII paths by default, so a name with an accent came back quoted, never
   matched the index, and the sweep failed on it forever looking like a real finding. Every git
   call here reads with core.quotePath=false.
4. Bare mode called `git hash-object` on a path deleted from the working tree but not staged,
   which raises. That state is now named.

The pass line counts what it examined and names any deletion, so a deletion is visible rather
than silent.
"""

from __future__ import annotations

import argparse
import os
import subprocess
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
REPO = ROOT


def git(*args: str) -> str:
    result = subprocess.run(["git", "-C", REPO, "-c", "core.quotePath=false"] + list(args),
                            capture_output=True, text=True)
    if result.returncode != 0:
        raise SystemExit("git %s failed: %s" % (" ".join(args), result.stderr.strip()))
    return result.stdout.strip()


def blob(path: str) -> str:
    return git("hash-object", path)


def at_head(path: str) -> str | None:
    result = subprocess.run(["git", "-C", REPO, "-c", "core.quotePath=false",
                             "rev-parse", "--verify", "--quiet", "HEAD:%s" % path],
                            capture_output=True, text=True)
    return result.stdout.strip() if result.returncode == 0 else None


def staged(path: str) -> bool:
    """Is this path's index entry different from HEAD's?"""
    listed = git("diff", "--cached", "--name-only")
    return path in listed.splitlines()


def in_index(path: str) -> bool:
    """Does the index hold an entry for this path at all?

    A path staged for deletion has no index entry, so `git ls-files -s -- <path>` prints nothing
    and the naive `.split()[1]` raises IndexError instead of reporting a verdict.
    """
    listed = git("ls-files", "-s", "--", path)
    return bool(listed.strip())


def mode_at_head(path: str) -> str | None:
    out = git("ls-tree", "HEAD", "--", path).split()
    return out[0] if len(out) >= 1 and out[0] in ("100644", "100755", "120000") else None


def mode_in_index(path: str) -> str | None:
    out = git("ls-files", "-s", "--", path).split()
    return out[0] if len(out) >= 1 and out[0] in ("100644", "100755", "120000") else None


def mode_worktree(path: str) -> str:
    full = os.path.join(REPO, path)
    return "100755" if os.access(full, os.X_OK) else "100644"


def staged_deletion(path: str) -> bool:
    """A file HEAD has, the index has dropped, and the working tree no longer carries.

    That is a commit deleting a file, which is a normal commit. Failing it made every
    deletion impossible to commit through the hook.
    """
    return at_head(path) is not None and not in_index(path) and not os.path.exists(
        os.path.join(REPO, path))


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--intends", nargs="*", default=[],
                    help="files the commit says it changes")
    ap.add_argument("--intends-all", action="store_true",
                    help="every path that differs from HEAD in the working tree")
    ap.add_argument("--defer", nargs="*", default=[],
                    help="paths this commit deliberately leaves unstaged, because the landing "
                         "commits them next: a page and its record are two commits, and the "
                         "record cannot be in the commit whose page it names")
    ap.add_argument("--root", default=ROOT, help="the repository to check (a test uses a temp one)")
    args = ap.parse_args(argv)
    global REPO
    REPO = args.root

    intended = list(args.intends)
    has_head = subprocess.run(["git", "-C", REPO, "rev-parse", "--verify", "--quiet", "HEAD"],
                              capture_output=True, text=True).returncode == 0
    if args.intends_all and not has_head:
        # A repository with no commits yet has no HEAD to diff against, and `git diff HEAD`
        # dies with "ambiguous argument 'HEAD'". Every tracked file is new in that state, so
        # check them as new rather than blocking the very first commit.
        intended.extend(p for p in git("ls-files").splitlines() if p and p not in intended)
    elif args.intends_all:
        # Everything a commit would carry, staged or not. `git diff --name-only` is the wrong
        # base: once the work is staged it is empty, so a pre-commit hook built on it compares
        # nothing and passes. That bug was in the shipped version of this file.
        changed = git("diff", "HEAD", "--name-only").splitlines()
        intended.extend(p for p in changed if p not in intended)
    # The record is deferred rather than forgotten. A landing that publishes a page writes the
    # record against that page's commit, which does not exist until the page is committed, so the
    # record is unstaged for the page commit on purpose. Without this the hook and land.py refused
    # every page landing for demanding that the next commit's file be staged during this one, and
    # the two rules could not both hold. What keeps it honest: a deferred path that is also staged
    # is a contradiction, and is refused.
    # A deferred path is one this commit does not carry. That is only true while it is unstaged: in
    # the record's own commit the record IS staged, and then it is checked like any other file.
    # Making the deferral unconditional refused the stamp commit for having nothing left to check,
    # which is the same conflict as before with the sides swapped.
    deferred = []
    still_intended = []
    for path in intended:
        if path in args.defer:
            entry = git("ls-files", "-s", "--", path).split()
            head = at_head(path)
            staged_here = len(entry) >= 2 and (head is None or entry[1] != head)
            if not staged_here:
                deferred.append(path)
                continue
        still_intended.append(path)
    intended = still_intended

    if deferred:
        print("deferred: %s - unstaged on purpose; the landing commits it next"
              % ", ".join(deferred))

    if not intended and not args.intends_all:
        # Bare invocation happens in the repo-wide check sweep, where there is no commit to
        # check. Rather than reporting nothing to do (the "0 checks, ok" failure mode), compare
        # every tracked file against its index blob, which is never zero files of work.
        tracked = [p for p in git("ls-files").splitlines() if p]
        if not tracked:
            print("STAGING: examined no files at all - this is not a pass", file=sys.stderr)
            return 1
        skipped = []
        unreadable = []
        missing = []
        for path in tracked:
            entry = git("ls-files", "-s", "--", path).split()
            if len(entry) < 2:
                # No index entry for a path ls-files just named: report it, never crash on it.
                unreadable.append(path)
                continue
            if not os.path.exists(os.path.join(REPO, path)):
                # In the index but gone from the working tree and not staged as a deletion:
                # hashing it would raise, so name the state instead of crashing on it.
                missing.append(path)
                continue
            if blob(path) != entry[1]:
                skipped.append(path)
        for path in unreadable[:20]:
            print("STAGING: %s is tracked but has no readable index entry" % path,
                  file=sys.stderr)
        if unreadable:
            print("STAGING: %d of %d tracked file(s) have no index entry"
                  % (len(unreadable), len(tracked)), file=sys.stderr)
            return 1
        for path in missing[:20]:
            print("STAGING: %s is deleted from the working tree and not staged as a deletion"
                  % path, file=sys.stderr)
        if missing:
            print("STAGING: %d of %d tracked file(s) deleted and not staged"
                  % (len(missing), len(tracked)), file=sys.stderr)
            return 1
        for path in skipped[:20]:
            print("STAGING: %s differs from the index; a commit now would not include it" % path,
                  file=sys.stderr)
        if skipped:
            print("STAGING: %d of %d tracked file(s) differ from the index"
                  % (len(skipped), len(tracked)), file=sys.stderr)
            return 1
        print("%d tracked file(s) examined, each identical to its index blob" % len(tracked))
        return 0
    # A commit that intends every change has to see files HEAD does not have. The list above is
    # derived from a diff against HEAD, so a brand-new file never appears in it, and a commit can
    # ship without the file its own message describes. Ask git for the untracked set separately.
    untracked_all = [line[3:].strip() for line in subprocess.run(
        ["git", "-C", REPO, "status", "--porcelain", "--untracked-files=all"],
        capture_output=True, text=True).stdout.splitlines() if line.startswith("??")]
    if untracked_all:
        print("STAGING: %d untracked file(s) are not in the index and this check cannot see them "
              "in a diff against HEAD: %s" % (len(untracked_all), ", ".join(untracked_all[:6])),
              file=sys.stderr)
        print("STAGING: stage them with git add, or the commit will ship without them",
              file=sys.stderr)
        return 1

    if not intended:
        # --intends-all with an empty list. The honest reason matters here: an empty list can mean
        # the tree matches HEAD, or it can mean every change is a file HEAD has never heard of,
        # because this routine derives its list from a diff against HEAD. Those are opposite
        # states and only one of them means "nothing to commit".
        untracked = subprocess.run(["git", "-C", REPO, "status", "--porcelain", "--untracked-files=all"],
                                   capture_output=True, text=True).stdout.splitlines()
        new_files = [line[3:].strip() for line in untracked if line.startswith("??")]
        if new_files:
            print("STAGING: %d untracked file(s) are not in the index, and this check derives its "
                  "list from a diff against HEAD, which cannot see a file HEAD does not have: %s"
                  % (len(new_files), ", ".join(new_files[:6])), file=sys.stderr)
            print("STAGING: stage them with git add, or the commit will ship without them",
                  file=sys.stderr)
            return 1
        print("STAGING: --intends-all named no files, and the tree is clean against HEAD with no "
              "untracked files, so there is nothing to check and nothing to commit",
              file=sys.stderr)
        return 1

    # core.checkStat=false is the setting that makes this environment dangerous: git stops
    # comparing file sizes when it looks at the stat cache, so a same-size edit is invisible to
    # `git add` and `git status` reports the tree clean. Name the setting rather than only the
    # symptom, so a reader knows which edits are at risk.
    stat_check = subprocess.run(["git", "-C", REPO, "config", "--get", "core.checkStat"],
                                capture_output=True, text=True).stdout.strip()
    if stat_check.lower() == "false":
        print("note  core.checkStat=false in this repository: a same-size edit is invisible to "
              "git add and git status reports the tree clean. Blob hashes below are the evidence, "
              "not the status output. To stage a file git skipped, "
              "git update-index --cacheinfo 100644,$(git hash-object FILE),FILE")
    else:
        print("note  core.checkStat is %s here; blob hashes below are the evidence either way, "
              "never the status output" % (stat_check or "unset (git's default)"))

    problems = []
    deletions = []
    for path in intended:
        full = os.path.join(REPO, path)
        if not os.path.exists(full):
            if staged_deletion(path):
                deletions.append(path)
                continue
            problems.append("%s does not exist in the working tree" % path)
            continue
        head = at_head(path)
        working = blob(path)
        # Staged is not the same as current: a path can be staged and then edited again, and the
        # commit would ship the older bytes while every other check passes. Compare the index blob
        # with the working tree and name both hashes. This runs before the new-file branch, because
        # a file staged and then edited again is exactly the case that slipped through.
        index_line = git("ls-files", "-s", "--", path).split()
        if len(index_line) >= 2 and index_line[1] != working:
            problems.append(
                "%s is staged with %s but the working tree now holds %s - stage it again"
                % (path, index_line[1][:12], working[:12]))
            continue
        if head is None:
            # A new file has no HEAD blob to differ from; it is either staged or it is not.
            if not staged(path):
                problems.append("%s is new and not staged" % path)
            continue
        elif working == head:
            # A chmod keeps the blob identical, so a mode-only change is invisible to a hash
            # comparison. Compare the mode too, or the guard blocks a commit that only sets a
            # file executable - which is exactly how a hook arrives non-executable.
            head_mode = mode_at_head(path)
            work_mode = mode_worktree(path)
            if head_mode and work_mode != head_mode:
                if mode_in_index(path) != work_mode:
                    problems.append(
                        "%s changed mode only (%s -> %s) and that mode is not staged"
                        % (path, head_mode, work_mode))
                continue
            problems.append(
                "%s is byte-identical to HEAD, so the commit cannot change it - if you edited "
                "it, git's stat cache skipped it: run touch %s and stage it again" % (path, path))
            continue
        if not staged(path):
            problems.append("%s differs from HEAD but is not staged" % path)

    if problems:
        for problem in problems:
            print("STAGING: " + problem, file=sys.stderr)
        return 1
    if not has_head:
        print("%d file(s) intended; this repository has no HEAD yet, so every one is new"
              % len(intended))
        return 0
    note = ""
    if deletions:
        note = ", %d staged deletion(s): %s" % (len(deletions), ", ".join(deletions[:5]))
    print("%d file(s) intended, each staged with a different blob or mode than HEAD%s"
          % (len(intended), note))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
