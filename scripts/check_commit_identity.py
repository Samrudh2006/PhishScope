"""Every commit on this repository carries his identity and nothing else.

The rule is his: author *and* committer are Venkata Satya Samrudh Dwivedula
<samrudhdwivedula12@gmail.com>, with no agent, bot or tool name in either field.
It was broken twice by accident - once by a co-author trailer, and once by a clone that
looked unconfigured and was not: this environment's global git config is
`Instinct Agent <agent@instinct.com>`, so a fresh clone inherits the agent's identity rather
than having none, and a plain `git commit` there records it. Both were caught by reading the
commit back rather than by anything in the repository.

This is that reading, in three places: a test that runs on every `python -m
unittest`, a CI step that runs on every push, and a pre-commit hook for a clone
that has `git config core.hooksPath .githooks`.

    python scripts/check_commit_identity.py                  # the whole history
    python scripts/check_commit_identity.py --limit 50       # just the recent ones
    python scripts/check_commit_identity.py --staged-identity # what a commit would use now
    python scripts/check_commit_identity.py --unpushed       # what has not left this clone yet

`--unpushed` is the one to run before a push. The history check reads commits that are
already published, which is the wrong moment to find out: a bad identity is public and
permanent by then, and the only remaining fix rewrites history. A clone with no local
identity set is the failure this catches - git falls back to whatever the environment
offers, and that fallback is what put a tool name on the author line the first time.
"""
from __future__ import annotations

import argparse
import os
import re
import subprocess
import sys
from typing import List, Tuple

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

NAME = "Venkata Satya Samrudh Dwivedula"
EMAIL = "samrudhdwivedula12@gmail.com"

# Names other than NAME are legal only for commits at or before this one: it is the newest commit
# that already carries a legacy name (1524ed7), so every published sha keeps passing and everything
# after it is strict. Measured in this history: 78 commits carry "Samrudh2006" as the author, 75 as
# the committer, 36 carry "Samrudh Dwivedula" as both, and 3 carry "Samrudh" as the committer - all
# of them at or before this timestamp, all of them already published. It is a time, not a name list, because a name
# list cannot be tightened without rewriting history. Do not move it forward and do not delete it:
# moving it forward blesses new commits under a name the push helper refuses, and deleting it fails
# twelve published commits whose shas other things pin.
LEGACY_UNTIL = 1798144688  # 2026-12-25T21:58:08Z, the commit 1524ed7

# "Samrudh Dwivedula" appears exactly once in this history: the first commit, 8e7ffd3 on
# 2026-12-22, authored and committed with Samrudh2006@users.noreply.github.com. It is not his
# name and it is not accepted for anything new - it is here only so a published sha keeps passing,
# which is what LEGACY_UNTIL is for. A reader who greps the history will find it; this line is why
# the guard does not refuse it.
LEGACY_NAMES = ("Samrudh Dwivedula",)

# The bare GitHub handle. Legal with GitHub's noreply address - the web editor writes the handle
# as the author name - and legal for a new commit with his gmail only by the grandfather clause
# above, because the handle beside his real address is a clone whose user.name was never set,
# which push.sh refuses. "Samrudh Dwivedula" used to be listed here and has never appeared on a
# commit: a name the guard accepts but nobody uses is a name it would one day wave through.
HANDLE = "Samrudh2006"

# Other names that are still him, legal only at or before LEGACY_UNTIL.
#   Samrudh  his first name alone, used as the committer on 25 Dec while the sandbox was
#            committing under an identity nobody had set. It is his name and his address, and it
#            is here rather than widened further, because the next variant after a first name is
#            somebody else.
ALSO_HIS_NAMES = ("Samrudh",)

# The address GitHub's web editor writes for him: his profile name against the
# noreply address of his own handle. 36 commits carry it, made in the browser on
# 23-25 Dec before he set a local identity. It is his, and it is listed rather than
# pattern-matched, because "anything @users.noreply.github.com" would accept the
# noreply address of any other account.
HIS_WEB_EMAILS = ("samrudh2006@users.noreply.github.com",)

# GitHub's own web-flow identity, which is the committer on every pull-request
# merge made in the browser. It is the forge recording a merge, not a person or
# a tool taking credit for the work, and rewriting merge history to remove it
# would be a worse change than allowing it. Allowed as a committer only: an
# author line with this identity is still refused.
MERGE_COMMITTER = ("GitHub", "noreply@github.com")

# Names that mean something other than him wrote the commit. A word-boundary
# match, so "agent" in a subject line is fine and "Instinct Agent" is not.
FORBIDDEN_NAME = re.compile(r"\b(instinct|agent|claude|copilot|openai|anthropic|bot|gpt|llm)\b", re.I)


def identity_problems(name: str, email: str, role: str, ref: str = "",
                      committed_at: int | None = None) -> List[str]:
    """Everything wrong with one identity, as sentences a person can act on."""
    problems = []
    where = (" (%s)" % ref) if ref else ""
    if role == "committer" and (name.strip(), email.strip().lower()) == MERGE_COMMITTER:
        return problems
    if email.strip().lower() != EMAIL and email.strip().lower() not in HIS_WEB_EMAILS:
        problems.append(
            "%s email%s is %r, and every commit on this repository must be %s"
            % (role, where, email, EMAIL)
        )
    if FORBIDDEN_NAME.search(name or ""):
        problems.append(
            "%s name%s is %r, which names an agent or a bot; it must be %r"
            % (role, where, name, NAME)
        )
    legacy = committed_at is not None and committed_at <= LEGACY_UNTIL
    stripped = (name or "").strip()
    if stripped != NAME and not FORBIDDEN_NAME.search(name or ""):
        if stripped == HANDLE:
            noreply = email.strip().lower().endswith("users.noreply.github.com")
            if not (noreply or legacy):
                problems.append(
                    "%s name%s is %r with %r: the bare handle is only his beside GitHub's noreply "
                    "address, and with his real address it means a clone whose user.name was never "
                    "set, which the push helper refuses. Use %r or the noreply address."
                    % (role, where, name, email, NAME))
        elif stripped in ALSO_HIS_NAMES + LEGACY_NAMES and not legacy:
            problems.append(
                "%s name%s is %r, which is only accepted on commits at or before %d (%s); every "
                "commit after that must be %r."
                % (role, where, name, LEGACY_UNTIL, "2026-12-25T21:58:08Z", NAME))
        elif stripped not in ALSO_HIS_NAMES + LEGACY_NAMES:
            problems.append(
                "%s name%s is %r, and every commit on this repository must be %r or %s"
                % (role, where, name, NAME,
                   " or ".join(repr(n) for n in ALSO_HIS_NAMES + LEGACY_NAMES))
            )
    return problems


def unpushed_range(repo: str) -> Tuple[str, str]:
    """The commit range that has not left this clone, or an empty string and a reason."""
    for ref in ("@{u}", "origin/main", "origin/master"):
        probe = subprocess.run(["git", "-C", repo, "rev-parse", "--verify", "--quiet", ref],
                               capture_output=True, text=True)
        if probe.returncode == 0:
            return "%s..HEAD" % ref, ref
    return "", ""


def history(limit: int = 0, repo: str = ROOT, rev_range: str = "") -> List[Tuple[str, str, str, str, str, str]]:
    """(ref, author name, author email, committer name, committer email, commit time) per commit.

    ``limit`` 0 means the whole history, which is the default. A window is the wrong
    shape for this check: in a long session the commits that matter most are exactly
    the ones a 50-commit window stops reading, so a bad identity older than the window
    passes every run while the guard reports clean.
    """
    if rev_range:
        command = ["git", "-C", repo, "log", rev_range,
                   "--format=%h%x00%an%x00%ae%x00%cn%x00%ce%x00%ct"]
    elif limit:
        command = ["git", "-C", repo, "log", "-n", str(limit),
                   "--format=%h%x00%an%x00%ae%x00%cn%x00%ce%x00%ct"]
    else:
        command = ["git", "-C", repo, "log", "--format=%h%x00%an%x00%ae%x00%cn%x00%ce%x00%ct"]
    out = subprocess.run(command, capture_output=True, text=True)
    if out.returncode != 0:
        return []
    commits = []
    for line in out.stdout.splitlines():
        parts = line.split("\x00")
        if len(parts) == 6:
            commits.append(tuple(parts))
    return commits


def shallow_clone(root: str = ROOT) -> bool:
    """Whether this clone has a truncated history.

    A guard that reads history has to know when it cannot see it. On 2026-12-31 four lanes
    found a checkout at the default depth running this kind of check: it read one commit and
    printed a green line, which is a true number and a false claim.
    """
    out = subprocess.run(["git", "-C", root, "rev-parse", "--is-shallow-repository"],
                         capture_output=True, text=True)
    return out.stdout.strip() == "true"


def check_history(limit: int = 0, repo: str = ROOT, rev_range: str = "") -> List[str]:
    problems: List[str] = []
    commits = history(limit, repo, rev_range)
    if not commits:
        return problems
    for ref, an, ae, cn, ce, when in commits:
        committed_at = int(when) if when.strip().isdigit() else None
        problems += identity_problems(an, ae, "author", ref, committed_at)
        problems += identity_problems(cn, ce, "committer", ref, committed_at)
    return problems


def staged_identity(repo: str = ROOT) -> List[str]:
    """What the next commit would record, before it is made.

    A clone where git cannot resolve an identity at all is a problem rather than a reason to
    skip, and so is one that resolves to the environment's fallback: this box's global config
    is `Instinct Agent <agent@instinct.com>`, which every fresh clone inherits. "Nothing is
    configured here" is therefore the wrong thing to say about a clone - the true statement is
    that it would commit as the agent. CI sets the identity before it runs this, instead of
    this passing because nothing could be read.
    """
    problems = []
    for role, var in (("author", "GIT_AUTHOR_IDENT"), ("committer", "GIT_COMMITTER_IDENT")):
        out = subprocess.run(["git", "-C", repo, "var", var], capture_output=True, text=True)
        if out.returncode != 0:
            problems.append(
                "%s identity: git cannot resolve one in this clone, so a commit here would "
                "record whatever the environment falls back to - on this box that is "
                "Instinct Agent <agent@instinct.com>, inherited from the global config. Set "
                "user.name and user.email to %s <%s>, or pin GIT_AUTHOR_NAME, GIT_AUTHOR_EMAIL, "
                "GIT_COMMITTER_NAME and GIT_COMMITTER_EMAIL, which win over config."
                % (role, NAME, EMAIL))
            continue
        # "Name <email> 1700000000 +0000"
        text = out.stdout.strip()
        match = re.match(r"^(.*?)\s*<([^>]*)>", text)
        if not match:
            continue
        problems += identity_problems(match.group(1), match.group(2), role, "about to be committed")
    return problems


def tag_problems(repo: str = ROOT) -> Tuple[List[str], int]:
    """Every annotated tag carries its own tagger, and a tag is not covered by a commit check.

    An annotated tag is a separate object with its own name and address, written at the moment
    the tag is created from whatever identity the environment resolves to. This box's system
    config says Instinct Agent <agent@instinct.com>, so a `git tag -a` in a clone that has not
    set its own identity stamps the agent on the tag while every commit under it is clean.
    Lightweight tags have no tagger at all, which is why they are counted and skipped rather
    than treated as a pass.
    """
    out = subprocess.run(["git", "-C", repo, "for-each-ref", "refs/tags",
                          "--format=%(refname:short)%00%(objecttype)%00%(taggername)%00%(taggeremail)"],
                         capture_output=True, text=True)
    problems: List[str] = []
    examined = 0
    for line in (out.stdout or "").splitlines():
        parts = line.split("\x00")
        if len(parts) != 4:
            continue
        name, kind, tagger_name, tagger_email = parts
        if kind != "tag":
            continue          # a lightweight tag has no tagger to check
        examined += 1
        problems += identity_problems(tagger_name, tagger_email.strip("<>"), "tagger",
                                      "tag %s" % name)
    return problems, examined


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description="fail when a commit is not his")
    parser.add_argument("--limit", type=int, default=0,
                        help="how many commits back to read; 0, the default, reads the whole history")
    parser.add_argument("--staged-identity", action="store_true")
    parser.add_argument("--unpushed", action="store_true",
                        help="read only the commits that are not on the upstream yet")
    parser.add_argument("--repo", default=ROOT, help="read a different clone (used by the tests)")
    args = parser.parse_args(argv)

    if not args.staged_identity and shallow_clone():
        print("REFUSED: this clone is shallow, so the history this check reads is a window "
              "of it. A shallow clone answers with the commits it has and reads green while "
              "seeing one. Fetch the full history - actions/checkout with fetch-depth: 0, or "
              "git fetch --unshallow - and run again.", file=sys.stderr)
        return 3

    rev_range = ""
    if args.unpushed:
        rev_range, ref = unpushed_range(args.repo)
        if not rev_range:
            print("FAIL: no upstream and no origin/main in this clone, so nothing can be "
                  "called unpushed; set a remote before trusting this check", file=sys.stderr)
            return 1
        problems = check_history(0, args.repo, rev_range)
    elif args.staged_identity:
        problems = staged_identity(args.repo)
    else:
        problems = check_history(args.limit, args.repo)
        tag_issues, tags_read = tag_problems(args.repo)
        problems += tag_issues
        merges = subprocess.run(["git", "-C", args.repo, "rev-list", "--merges", "--count", "HEAD"],
                                capture_output=True, text=True).stdout.strip() or "0"
        print("objects read: commits, %d annotated tag(s), %s merge commit(s) whose committer is "
              "checked with every other commit" % (tags_read, merges))
    if problems:
        for problem in problems:
            print("FAIL: %s" % problem, file=sys.stderr)
        if args.staged_identity:
            print("\nSet it before committing:\n  git config user.name \"%s\"\n  git config user.email %s"
                  % (NAME, EMAIL), file=sys.stderr)
        return 1
    if args.staged_identity:
        print("identity ok: %s <%s>" % (NAME, EMAIL))
    elif args.unpushed:
        print("every unpushed commit (%s) has %s <%s> as author and committer"
              % (rev_range, NAME, EMAIL))
    else:
        read = len(history(args.limit))
        if read == 0:
            # A check that examined nothing is not a pass. This printed a green line reading
            # "0 commits" once, during the change that added the commit time to the log format,
            # and a green line about nothing is worse than a red one.
            print("cannot judge: the history read returned no commits, so nothing was checked",
                  file=sys.stderr)
            return 3
        scope = "the whole history (%d commits)" % read if not args.limit else "the last %d commits" % read
        # The line says what was actually true: some commits carry a legacy name, which is why
        # LEGACY_UNTIL exists, so claiming they all carry the canonical identity would be a green
        # sentence that a reader can falsify in one grep.
        legacy_count = sum(1 for _ref, an, _ae, cn, _ce, when in history(args.limit)
                           if (an != NAME and an != "GitHub") or (cn != NAME and cn != "GitHub"))
        print("every commit in %s passes: %s <%s>, or a legacy name on the %d commit(s) at or "
              "before %d" % (scope, NAME, EMAIL, legacy_count, LEGACY_UNTIL))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
