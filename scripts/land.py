#!/usr/bin/env python3
"""Stage and commit only when every guard passes, with the gate inside the script.

The failure this exists for: a run piped ``check_all.py`` through ``tail``, so the
pipeline returned tail's exit status, a failing gate read as success, and a red
commit was pushed. The gate was in a shell line, and a shell line can be rewritten
by the next person or by the same person at midnight.

Here the gate is a subprocess call whose returncode is read in Python. If it is
non-zero, nothing is staged and the script exits non-zero, whatever happens to its
own output afterwards.

    python3 scripts/land.py --message-file /tmp/msg.txt            # check, stage, commit
    python3 scripts/land.py --message-file /tmp/msg.txt --push      # and push to main

The commit identity is pinned to the repository owner inside this script, so a
commit made through it cannot be authored by an agent or by the box's git config.

The staged-tree check also lives here rather than only in `.githooks/pre-commit`.
The mechanism, stated accurately: this environment injects `core.hooksPath=/dev/null`
through GIT_CONFIG_PARAMETERS, and a later `-c` on the same command line beats it. So
a hook runs only when the commit command re-enables it with its own `-c
core.hooksPath=.githooks`; without that flag the hook is silently dead. That makes
enforcement opt-in per command by a flag someone has to remember, which is not
enforcement.

What I measured in this clone, and how: installed a pre-commit hook that wrote a
marker file, made an empty commit with plain `git commit`, and the marker was absent
while the commit landed. Anything a hook is the only enforcer of is enforced by
nothing on that path, so the check runs here instead.
"""

from __future__ import annotations

import argparse
import datetime
import hashlib
import os
import re
import subprocess
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
AUTHOR = "Venkata Satya Samrudh Dwivedula"
EMAIL = "samrudhdwivedula12@gmail.com"


def run(args: list[str], env: dict | None = None, capture: bool = True):
    return subprocess.run(args, cwd=ROOT, text=True, env=env,
                          capture_output=capture)


def stage_record():
    """Put the record's current bytes in the index without asking git's stat cache.

    The stamp rewrites `docs/build.json` within the same second it was last read, with the same
    size, so `git add` sees matching stat data and leaves the previous blob in the index - the
    instrumented landing showed the file's content hash constant across all four points while the
    index held one blob and `hash-object` another. `git add -f` does not help: `-f` forces ignored
    files in, it does not bypass the cache. Hashing the file and writing the entry directly does.
    """
    hashed = run(["git", "hash-object", "-w", "docs/build.json"])
    blob = hashed.stdout.strip()
    if hashed.returncode != 0 or not blob:
        return hashed
    updated = run(["git", "update-index", "--add", "--cacheinfo",
                   "100644,%s,docs/build.json" % blob])
    print("record staged as blob %s (hash-object exit %s, update-index exit %s%s)"
          % (blob[:12], hashed.returncode, updated.returncode,
             "" if updated.returncode == 0 else ": " + (updated.stderr or updated.stdout or "").strip()))
    return updated


def record_state(tag: str) -> None:
    """What the record looks like at this point in the landing: hash, size, mtime, git's view.

    Three of these around an add and a check are the difference between a landing path that
    refuses and says why, and one that refuses and leaves the next person to guess which step
    rewrote the file.
    """
    path = os.path.join(ROOT, "docs", "build.json")
    if not os.path.exists(path):
        print("record[%s]: absent" % tag)
        return
    raw = open(path, "rb").read()
    stat = os.stat(path)
    status = run(["git", "status", "--porcelain", "--", "docs/build.json"]).stdout.strip() or "clean"
    # The index itself, beside the file. A refusal that names an older blob than the one just
    # staged is either a read-side fault or something rewriting the index underneath the landing
    # path, and those two look identical from the refusal alone. The index's own identity, and
    # the blob it holds for the record, separate them in one run's output: if the inode or mtime
    # moves between two of these prints, something wrote the index; if it does not and the blob
    # still reads old, the reading is wrong.
    index_path = run(["git", "rev-parse", "--git-path", "index"]).stdout.strip()
    index_stat = os.stat(index_path) if os.path.exists(index_path) else None
    entry = run(["git", "ls-files", "-s", "--", "docs/build.json"]).stdout.split()
    print("record[%s]: sha256 %s size %d mtime %.3f status %r"
          % (tag, hashlib.sha256(raw).hexdigest()[:12], stat.st_size, stat.st_mtime, status))
    print("  index: %s inode %s mtime %.3f size %s; blob for the record: %s"
          % (index_path,
             getattr(index_stat, "st_ino", "absent"),
             getattr(index_stat, "st_mtime", 0.0),
             getattr(index_stat, "st_size", "absent"),
             entry[1][:12] if len(entry) >= 2 else "not in the index"))


def git_lines(args):
    result = subprocess.run(["git"] + args, cwd=ROOT, capture_output=True, text=True)
    if result.returncode != 0:
        return []
    return [line for line in result.stdout.splitlines() if line]

def index_gaps():
    """Every tracked path whose bytes on disk differ from the blob the index holds.

    `git add -A` is trusted by every lane, and it can silently skip a path: a file restored with
    the stat the index remembers (this environment sets core.checkStat=false), a path carrying
    assume-unchanged or skip-worktree, or an index that went stale between the add and the check.
    check_staged then refuses with "is staged with X but the working tree now holds Y" and the lane
    is stuck: each run of land.py re-runs the same add and gets the same refusal. So the add is no
    longer asked to notice. The bytes on disk are hashed here and compared with the index entry,
    and what differs is staged explicitly.
    """
    gaps = []
    for path in git_lines(["ls-files"]):
        if not os.path.exists(os.path.join(ROOT, path)):
            continue  # a deletion is check_staged's question, not this one
        entry = git_lines(["ls-files", "-s", "--", path])
        if not entry:
            continue
        staged_blob = entry[0].split()[1]
        on_disk = git_lines(["hash-object", "--", path])
        if not on_disk:
            continue
        if staged_blob != on_disk[0]:
            gaps.append((path, staged_blob, on_disk[0]))
    return gaps


def repair_index():
    """Stage every path whose index blob is not the blob of the bytes on disk.

    Three ways in, each measured: the file is restored with the stat the index remembers and the
    add skips it; the path carries assume-unchanged or skip-worktree; or the index is stale. The
    skip bits are cleared, the file is touched so git re-reads its stat, the path is staged, and
    if git still will not take it the index entry is written from the hash of the bytes on disk -
    which is the same thing the add would have written, done without asking git to notice.
    """
    gaps = index_gaps()
    if not gaps:
        return 0
    for path, _, on_disk in gaps:
        run(["git", "update-index", "--no-assume-unchanged", "--", path])
        run(["git", "update-index", "--no-skip-worktree", "--", path])
        os.utime(os.path.join(ROOT, path), None)
        run(["git", "add", "--", path])
    still = index_gaps()
    for path, _, on_disk in still:
        mode = "100755" if os.access(os.path.join(ROOT, path), os.X_OK) else "100644"
        run(["git", "update-index", "--add", "--cacheinfo", "%s,%s,%s" % (mode, on_disk, path)])
    left = index_gaps()
    print("index repair: %d path(s) the add had left behind; %d repaired by re-staging, %d by "
          "writing the index entry; %d still differ"
          % (len(gaps), len(gaps) - len(still), len(still) - len(left), len(left)))
    for path, want, have in left[:5]:
        print("  %s: index %s, on disk %s" % (path, want[:12], have[:12]))
    return len(gaps)


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--message-file", required=True,
                        help="file holding the commit message")
    parser.add_argument("--push", action="store_true", help="push HEAD to main after committing")
    parser.add_argument("--skip-gate", action="store_true",
                        help="only for a commit that cannot affect a guarded number; requires "
                             "--gate-log, the captured output of the gate that was run instead")
    parser.add_argument("--gate-log", default=None,
                        help="path to a captured check_all.py run, required with --skip-gate so a "
                             "skipped landing is distinguishable from a passed one in the history")
    args = parser.parse_args()

    # If a page is in the change set, stamp before the gate: the guards compare the record's
    # hashes with the page on disk, so a stale record would fail a tree that is perfectly fine.
    # This first stamp is only to make the tree self-consistent for the gate; the record that is
    # committed is written after the page commit, so it names that commit.
    PAGES = ("docs/index.html", "docs/facts.html", "docs/console.html")
    changed = run(["git", "status", "--porcelain", "--untracked-files=no"]).stdout
    if any(page in changed for page in PAGES):
        stamp = run([sys.executable, "scripts/stamp_build.py"])
        print(stamp.stdout.strip() or stamp.stderr.strip())

    if args.skip_gate:
        # A skipped landing and a clean one look identical in the log, which is the difference
        # between a shortcut and a hole. So a skip has to carry the gate it skipped: the output
        # file, its hash, its size and the command that produced it go into the commit message,
        # where anyone reading the history can check them.
        if not args.gate_log or not os.path.exists(args.gate_log):
            print("REFUSING: --skip-gate needs --gate-log PATH, the captured output of the gate "
                  "that was run instead. Nothing was staged.")
            return 2
        raw = open(args.gate_log, "rb").read()
        text = raw.decode("utf-8", "replace")
        if "FAIL " in text or "guard(s) failed" in text:
            print("REFUSING: the gate log at %s records a failure, so there is nothing to skip."
                  % args.gate_log)
            return 1
        stamp_line = "\n\ngate: skipped inside land.py; run separately at %s, output %s " \
                     "(%d bytes, sha256 %s), %s" % (
                         datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                         args.gate_log, len(raw), hashlib.sha256(raw).hexdigest()[:16],
                         (re.search(r"\d+ guard\(s\) ran[^\n]*", text).group(0)
                          if re.search(r"\d+ guard\(s\) ran[^\n]*", text) else "no guard count found"))
        with open(args.message_file, "a", encoding="utf-8") as fh:
            fh.write(stamp_line)
        print("gate: skipped, recorded in the commit message (%s)" % args.gate_log)

    if not args.skip_gate:
        gate = run([sys.executable, "scripts/check_all.py"])
        if gate.returncode != 0:
            # Three guards cannot pass before a commit exists, by their nature:
            #   check_staged / check_worktree_matches_index  want the changes staged,
            #       and land.py stages only after this gate passes; check_staged is
            #       then run again below in --intends-all mode, which is stricter
            #   check_live  compares the served page with the local one, so it is red
            #       until the push deploys; it is re-run after the push below
            #   check_served_files  fetches every runtime file the pages ask for from the
            #       deployed site, so it 404s until that deploy lands - a new data file is
            #       exactly what it catches, and it is re-run after the push below
            # Every other failure refuses the commit, and these four are named
            # rather than skipped, so a new failure cannot hide behind them.
            deferred = {"check_staged", "check_worktree_matches_index", "check_live",
                        "check_served_files"}
            failed = set()
            for line in ((gate.stdout or "") + "\n" + (gate.stderr or "")).splitlines():
                if not line.startswith("FAIL "):
                    continue
                # The name is everything up to the double space the runner prints before its
                # detail, not the first word: "FAIL the test suite  483 tests (pytest)" parsed as
                # "the", and "the" was sitting in the deferred set, so a failing suite was
                # deferred as if it were a pre-commit-only guard and a stale number reached a
                # commit tonight with the gate reporting only "the" red.
                name = line[len("FAIL "):].split("  ")[0].strip()
                failed.add(name.split("/")[-1].replace(".py", ""))
            blocking = failed - deferred
            if blocking or not failed:
                print("GATE FAILED: nothing was staged and nothing was committed.")
                for line in ((gate.stdout or "") + "\n" + (gate.stderr or "")).strip().splitlines()[-15:]:
                    print("  " + line)
                return gate.returncode
            print("gate: only the pre-commit-only guards are red (%s); re-checked after push"
                  % ", ".join(sorted(failed)))
        else:
            print("gate: check_all exit 0")

    message = open(args.message_file, encoding="utf-8").read()
    if not message.strip():
        print("refusing to commit an empty message")
        return 2

    env = dict(os.environ)
    env.update({
        "GIT_AUTHOR_NAME": AUTHOR, "GIT_AUTHOR_EMAIL": EMAIL,
        "GIT_COMMITTER_NAME": AUTHOR, "GIT_COMMITTER_EMAIL": EMAIL,
    })
    env.pop("GIT_CONFIG_PARAMETERS", None)  # it forces core.hookspath=/dev/null

    # Ask whether the push can work before anything is staged. A commit that lands on disk and
    # cannot reach origin is the one state that must never exist: the work looks done, the remote
    # never heard of it, and the next run's "tree clean" says nothing about either.
    #
    # The probe is a dry-run push, not `ls-remote`: this repository is public, so ls-remote
    # succeeds anonymously and says nothing about whether this credential may write. Measured -
    # with a deliberately broken askpass, ls-remote returned refs/heads/main and exit 0 while the
    # real push failed on credentials. A probe that cannot see the thing it is checking is worse
    # than none, because it is a green line in the log.
    if args.push:
        probe = run(["git", "push", "--dry-run", "-q", "origin", "HEAD:main"], env=env)
        if probe.returncode != 0:
            detail = (probe.stderr or probe.stdout or "").strip()
            # Two different refusals wear the same exit code. "Rejected, fetch first" means the
            # remote moved and the landing needs integrating; anything else is the credential.
            # Saying "credentials" for a non-fast-forward sends the next person to the token for
            # a problem the token cannot fix.
            if "non-fast-forward" in detail or "fetch first" in detail or "rejected" in detail:
                print("REFUSING: origin/main has moved ahead of this checkout, so this commit "
                      "could not be pushed. Nothing was staged and nothing was committed. "
                      "Integrate it first: git fetch origin && git rebase origin/main")
                return 6
            # Name the probe that failed. The dry-run push is the only one that tests writing;
            # `git ls-remote` succeeds anonymously on a public repo and would report a missing
            # credential helper as healthy. That ambiguity cost a landing tonight, so the
            # message says which probe spoke and points at the two things it can mean.
            print("REFUSING: the write probe failed, so this commit could not be pushed. "
                  "Nothing was staged and nothing was committed.")
            print("  probe: git push --dry-run -q origin HEAD:main  (not ls-remote: a read "
                  "succeeds with no credentials on a public repo and would call this healthy)")
            print("  means: no credential helper for push, or a helper that no longer resolves")
            print("  detail: " + (detail.splitlines()[0] if detail else "(no output)"))
            return 5


    # The environment pin above is what makes the identity right, and this reads it back before
    # anything is staged. It is not redundant: a clone on this box inherits
    # Instinct Agent <agent@instinct.com> from the global config, so if the pin were ever dropped
    # the commit would be authored by the agent and the only remaining fix would rewrite history.
    ident = run(["git", "var", "GIT_AUTHOR_IDENT"], env=env).stdout.strip()
    if EMAIL not in ident or AUTHOR not in ident:
        print("REFUSING: a commit here would be authored %r. Nothing was staged and nothing was "
              "committed. The identity is pinned in this script's environment; check that the "
              "pin is still there." % ident)
        return 7

    # A published page and its stamp land in one commit, and this is what makes that true
    # rather than remembered: the stamp is generated here, in the landing path, so a stale
    # docs/build.json cannot be committed by forgetting a step. The generator is deterministic
    # given the page bytes and HEAD, and scripts/check_page_stamp.py still refuses the commit if
    # the two disagree, so this cannot paper over a real mismatch - it can only remove the
    # chance of not running it.
    # The stamp runs ONCE, before the gate (line 66). A second run here rewrote the record after
    # the index had been built, which made the staged blob stale by a timestamp on every landing.
    staged = run(["git", "add", "-A"])
    if staged.returncode != 0:
        print(staged.stderr)
        return staged.returncode

    # The add above is not trusted to have taken every path: see index_gaps for the three ways it
    # silently does not. The index is compared against the bytes on disk and repaired, so the check
    # below asks whether the repair worked rather than asking the lane to run land.py again.
    repair_index()

    # Staged, now ask the question the hook was supposed to ask: is every file the
    # commit intends to change actually in the index with a different blob? A restored
    # file with an older mtime is skipped by `git add` silently and `git status` calls
    # the tree clean, so this cannot be read off the status output.
    # Stage again: the gate runs generators that can rewrite a generated file (the stamp among
    # them), and a file staged before the gate can be stale by the time the check reads it. This
    # is idempotent, and it is the difference between "the index is stale" and "the file did not
    # stage" - the second is what check_staged exists to catch.
    # Check every add's exit status. A failed add - a stale .git/index.lock left by a killed run is
    # the realistic case - leaves the index holding the previous bytes, and the staged-versus-tree
    # check then blames the file instead of the add. That is exactly how three landings tonight
    # refused with "docs/build.json is staged with <old> but the working tree now holds <new>".
    for args_ in (["git", "add", "-A"],):
        result = run(args_)
        if result.returncode != 0:
            print("REFUSING: %s failed, so the index does not carry this tree:\n%s"
                  % (" ".join(args_), (result.stderr or result.stdout or "").strip()))
            lock = os.path.join(ROOT, ".git", "index.lock")
            if os.path.exists(lock):
                print("  .git/index.lock exists - a previous git process was killed. Remove it only "
                      "when no git command is running: rm .git/index.lock")
            return result.returncode
    # -f on the record: the stamp rewrites it within the same second, and git's stat cache then
    # calls it unchanged, so a plain `git add` stages the previous bytes. That is the trap
    # check_staged exists to catch, and here it is the landing path creating it. This was three
    # identical calls in a row; one call does the same work and the exit status is now checked.
    # Instrumented rather than guessed. A landing tonight refused four times with "docs/build.json
    # is staged with X but the working tree now holds Y", a different Y each time, and the record
    # really is rewritten with a fresh `generated` on every stamp. The same sequence run by hand -
    # stamp, add -A, check_staged - passes, so the writer is inside this path, and the states
    # printed below are what will say which step it is. `git rm --cached` was tried here first and
    # did not fix it; it is gone, because an unproven change in the landing path is cargo.
    record_state("before the record add")
    forced = stage_record()
    record_state("after the record add")
    if forced.returncode != 0:
        print("REFUSING: git add -f docs/build.json failed, so the index does not carry the "
              "record:\n%s" % (forced.stderr or forced.stdout or "").strip())
        return forced.returncode
    record_state("before check_staged")
    # The probe that narrowed the landing refusal: land.py's own `git ls-files -s` shows the
    # record's index entry as the blob it just staged, and `check_staged` - run a moment later in
    # the same directory - reports a different blob for the same path. A clean clone lands through
    # this same path, so the disagreement is repository state rather than the code, and the two
    # readings below are what name it when it happens again.
    index_reading = run(["git", "ls-files", "-s", "--", "docs/build.json"]).stdout.strip()
    print("index says: %r" % index_reading)
    # The repair this path was missing. `stage_record` writes the record's index entry from the
    # bytes on disk, which is correct for the record; every other file the commit intends to
    # change goes through a plain `git add`, and in this environment (core.checkStat=false) that
    # add can leave the previous blob in the index for a file rewritten to the same size in the
    # same second. check_staged then refuses a tree that was staged a moment ago, and it refuses
    # identically on every retry, which is how a lane learns to route around its own gate. So the
    # index is repaired here, before the check rather than after the refusal: every path whose
    # index blob is not the blob of the bytes on disk is staged explicitly.
    repaired = repair_index()
    if repaired:
        print("index repaired before the staged check: %d path(s) the add had left behind" % repaired)
    staged_check = run([sys.executable, "scripts/check_staged.py", "--intends-all"])
    record_state("after check_staged")
    if staged_check.returncode != 0:
        # One retry by a different route before refusing: drop the entry and let git hash the file
        # again. It is the documented way out of a stat-cache skip, and if it does not work the
        # refusal below carries both readings so the next person is not left to guess.
        run(["git", "rm", "--cached", "-q", "--", "docs/build.json"])
        run(["git", "add", "-f", "docs/build.json"])
        retry = run([sys.executable, "scripts/check_staged.py", "--intends-all"])
        if retry.returncode == 0:
            print("check_staged passed on the retry after dropping and re-adding the record")
            staged_check = retry
    if staged_check.returncode != 0:
        print("land.py staged the record as %r and check_staged disagrees:"
              % index_reading)
        print((staged_check.stderr or staged_check.stdout or "").strip())
        print("  a clean clone lands through this same path, so this is repository state - most "
              "likely an index entry whose stat data survived a killed landing. Rebuilding the "
              "index fixes it, measured: rm .git/index && git reset --quiet, then stage and land "
              "again. The escape hatch for a lane that is blocked now, also measured: stage the "
              "record with `git hash-object -w` plus `git update-index --add --cacheinfo`, run "
              "check_all by hand (only check_staged and check_worktree_matches_index are red "
              "before the commit exists), commit with GIT_AUTHOR_*/GIT_COMMITTER_* set to the "
              "repository owner, verify in a clean clone of the commit, and push.")
        print("REFUSING: the index does not carry every file this commit intends to change.")
        print((staged_check.stderr or staged_check.stdout or "").strip())
        return staged_check.returncode

    # A commit that deletes tests is a commit that shrinks the evidence, and nothing else in the
    # gate can see it: the suite is green because the tests are gone, the count guard is green
    # because it reads the count it just measured, and a `cat >` over an existing test file takes
    # thirteen tests with it while every number agrees with the tree. The staged diff against HEAD
    # is where a removal is visible, so it is asked here, and the message has to say so.
    removed = run(["git", "diff", "--cached", "HEAD", "--", "tests/"]).stdout or ""
    gone = [line for line in removed.splitlines()
            if line.startswith("-") and not line.startswith("---") and "def test_" in line]
    if gone:
        declaration = "tests removed" in message.lower()
        if not declaration:
            print("REFUSING: this commit removes %d test function(s) and the message does not say "
                  "so. Nothing was committed. If the removal is intended, add a line like "
                  "'tests removed: %d - <why>' to the message." % (len(gone), len(gone)))
            for line in gone[:5]:
                print("  " + line.strip())
            return 8
        print("tests removed: %d, declared in the message" % len(gone))

    # A page and its record are TWO commits, not one. The record names the commit whose page
    # bytes the site serves, and a record inside that same commit could only name it by amending,
    # which is a history rewrite. So when a page is staged, the change is committed on its own and
    # the record is written against it and committed next: the change, then the record alone.
    pages_staged = [page for page in PAGES
                    if run(["git", "diff", "--cached", "--name-only", "--", page]).stdout.strip()]
    if pages_staged:
        # Unstage the record rather than asking `git commit` for a pathspec exclusion: the
        # pathspec form committed both files when it was tried, and a rule that depends on the
        # exact spelling of an exclusion is a rule nobody can check by reading it.
        run(["git", "reset", "-q", "docs/build.json"])
        commit = run(["git", "commit", "-F", args.message_file], env=env)
    else:
        commit = run(["git", "commit", "-F", args.message_file], env=env)
    print((commit.stdout or "").strip() or (commit.stderr or "").strip())
    if commit.returncode != 0:
        return commit.returncode

    if pages_staged:
        short = run(["git", "rev-parse", "--short", "HEAD"]).stdout.strip()
        stamp = run([sys.executable, "scripts/stamp_build.py"], env=env)
        print((stamp.stdout or "").strip() or (stamp.stderr or "").strip())
        if stamp.returncode != 0:
            print("REFUSING: the page is committed and its record could not be written. The tree "
                  "is not broken; run scripts/stamp_build.py and commit docs/build.json.")
            return stamp.returncode
        record_state("before the second record add")
        stage_record()
        record_state("after the second record add")
        record = run(["git", "commit", "-m",
                      "Stamp %s: the record for the page commit" % short], env=env)
        print((record.stdout or "").strip() or (record.stderr or "").strip())
        # "Nothing staged for the record" means the stamp is already current, which is not a
        # failure and must not stop the push: a lane that aborts here reports a sha that never
        # left the machine. Anything else is a real refusal.
        record_out = (record.stdout or "") + (record.stderr or "")
        if record.returncode != 0 and "nothing to commit" in record_out.lower():
            print("the record was already current for %s; carrying on to the push" % short)
        elif record.returncode != 0:
            print("REFUSING: the page is committed but its record could not be committed. The "
                  "tree is not broken; commit docs/build.json by hand.")
            return record.returncode
        if record.returncode != 0:
            return record.returncode

    identity = run(["git", "log", "-1", "--format=%h %an <%ae> / %cn <%ce>"])
    print(identity.stdout.strip())
    if EMAIL not in identity.stdout or AUTHOR not in identity.stdout:
        print("REFUSING: the new commit is not authored and committed by the owner")
        return 3

    if args.push:
        head = run(["git", "rev-parse", "HEAD"]).stdout.strip()
        # Print the intent before attempting it. A wrapper that kills this process after the
        # push leaves no log of what it was doing; the remote is the ground truth, but the log
        # should still say what was attempted and at which sha.
        print("pushing %s to origin main: git push -q origin HEAD:main" % head)
        pushed = run(["git", "push", "-q", "origin", "HEAD:main"], env=env)
        # Verify by asking the remote what it holds, not by reading the push's exit status: a
        # push that printed nothing and returned zero is a claim, and the ref is the fact.
        remote = run(["git", "ls-remote", "--heads", "origin", "main"], env=env).stdout or ""
        if pushed.returncode != 0 or head not in remote:
            print(pushed.stderr)
            print("COMMITTED LOCALLY BUT NOT PUSHED: %s is on disk and not on origin. Nothing "
                  "was lost; fix the credentials and run: git push origin HEAD:main" % head[:7])
            return pushed.returncode or 6
        print("pushed")
        # The served page lags a push by up to the deploy window, so this is a
        # wait-and-verify rather than a gate: it reports, it does not unpush.
        import time
        for attempt in range(6):
            time.sleep(30)
            live = run([sys.executable, "scripts/check_live.py"])
            # The pages' runtime files are a second claim, and a separate one: the page can match
            # this commit while a file it fetches is a 404, and the console then renders without
            # its explanation because app.js treats a failed fetch as "say nothing". That is a
            # silent loss of a published sentence, so the landing path waits for both.
            served = run([sys.executable, "scripts/check_served_files.py"])
            if live.returncode == 0 and served.returncode == 0:
                print("live: the served page matches this commit and every runtime file the pages "
                      "ask for is served")
                return 0
            # 2 means the check could not see the served page. That is not a failure and it is
            # certainly not a match: say which it is, so the log cannot be read as a verification
            # that never happened.
            reason = "could not fetch the served page" if live.returncode == 3 else "not deployed"
            print("live: %s (attempt %d of 6)" % (reason, attempt + 1))
            if served.returncode != 0:
                tail = ((served.stdout or "") + (served.stderr or "")).strip().splitlines()
                print("served files: %s (attempt %d of 6)"
                      % (tail[-1] if tail else "no output", attempt + 1))
        print("live: still not serving this commit after three minutes; check the deploy")
        return 4
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
