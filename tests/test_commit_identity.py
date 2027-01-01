"""The identity guard, proven on repositories built to break it.

The rule is his: no agent, bot or tool name on any commit, author or committer. The
failure mode that produced the first bad commit was a clone with no local identity set,
where git falls back to whatever the environment offers. So these tests build real
repositories and commit into them with that fallback in place, then require the guard to
say so - and require it to stay quiet on a clean one, because a guard that fails on
everything is as useless as one that passes on everything.
"""

from __future__ import annotations

import os
import subprocess

from scripts.check_commit_identity import EMAIL, NAME, check_history, unpushed_range

GOOD_ENV = {"GIT_AUTHOR_NAME": NAME, "GIT_AUTHOR_EMAIL": EMAIL,
            "GIT_COMMITTER_NAME": NAME, "GIT_COMMITTER_EMAIL": EMAIL}


def _git(repo: str, *args: str, env: dict | None = None) -> subprocess.CompletedProcess:
    full = dict(os.environ)
    full.update({"GIT_CONFIG_GLOBAL": "/dev/null", "GIT_CONFIG_SYSTEM": "/dev/null"})
    if env:
        full.update(env)
    return subprocess.run(["git", "-C", repo] + list(args), capture_output=True, text=True, env=full)


def _repo(tmp_path) -> str:
    repo = str(tmp_path / "repo")
    os.makedirs(repo)
    _git(repo, "init", "-q", "-b", "main")
    return repo


def _commit(repo: str, env: dict) -> None:
    with open(os.path.join(repo, "file.txt"), "a", encoding="utf-8") as fh:
        fh.write("x\n")
    _git(repo, "add", "file.txt")
    _git(repo, "commit", "-q", "-m", "a commit", env=env)


def test_a_clean_commit_passes(tmp_path):
    repo = _repo(tmp_path)
    _commit(repo, GOOD_ENV)
    assert check_history(repo=repo) == []


def test_a_tool_name_on_the_author_line_is_refused(tmp_path):
    """The exact fallback that broke it: no identity configured, so the environment's
    name is what git records."""
    repo = _repo(tmp_path)
    env = dict(GOOD_ENV, GIT_AUTHOR_NAME="Instinct Agent")
    _commit(repo, env)
    problems = check_history(repo=repo)
    assert any("author name" in p and "agent" in p.lower() for p in problems), problems


def test_a_tool_name_on_the_committer_line_is_refused(tmp_path):
    repo = _repo(tmp_path)
    env = dict(GOOD_ENV, GIT_COMMITTER_NAME="Instinct Agent")
    _commit(repo, env)
    problems = check_history(repo=repo)
    assert any("committer name" in p for p in problems), problems


def test_a_foreign_address_is_refused_even_with_his_name(tmp_path):
    repo = _repo(tmp_path)
    env = dict(GOOD_ENV, GIT_COMMITTER_EMAIL="someone@example.com")
    _commit(repo, env)
    problems = check_history(repo=repo)
    assert any("committer email" in p for p in problems), problems


def test_a_clone_with_no_remote_cannot_claim_to_be_clean(tmp_path):
    """`--unpushed` in a clone with no upstream has nothing to compare against. Passing
    silently there is how a bad commit gets pushed, so it must fail loudly instead."""
    repo = _repo(tmp_path)
    _commit(repo, GOOD_ENV)
    rev_range, _ = unpushed_range(repo)
    assert rev_range == "", "a repository with no remote must not report an unpushed range"


def test_an_unpushed_bad_commit_is_caught_before_it_leaves(tmp_path):
    origin = str(tmp_path / "origin.git")
    subprocess.run(["git", "init", "-q", "--bare", origin], capture_output=True, text=True)
    repo = _repo(tmp_path)
    _commit(repo, GOOD_ENV)
    _git(repo, "remote", "add", "origin", origin)
    _git(repo, "push", "-q", "-u", "origin", "main", env=GOOD_ENV)
    assert check_history(repo=repo, rev_range=unpushed_range(repo)[0]) == []

    _commit(repo, dict(GOOD_ENV, GIT_AUTHOR_NAME="Instinct Agent"))
    rev_range, _ = unpushed_range(repo)
    assert rev_range.endswith("..HEAD")
    problems = check_history(repo=repo, rev_range=rev_range)
    assert problems, "an unpushed commit with a tool name must be refused before the push"


# --- the fleet rule: the bare handle is his only beside GitHub's noreply address ----------

HANDLE_GMAIL = {"GIT_AUTHOR_NAME": "Samrudh2006", "GIT_AUTHOR_EMAIL": EMAIL,
                "GIT_COMMITTER_NAME": "Samrudh2006", "GIT_COMMITTER_EMAIL": EMAIL}
HANDLE_NOREPLY = {"GIT_AUTHOR_NAME": "Samrudh2006",
                  "GIT_AUTHOR_EMAIL": "Samrudh2006@users.noreply.github.com",
                  "GIT_COMMITTER_NAME": "Samrudh2006",
                  "GIT_COMMITTER_EMAIL": "Samrudh2006@users.noreply.github.com"}


def _identity_problems(name, email, when):
    from scripts.check_commit_identity import identity_problems
    return identity_problems(name, email, "author", "test", when)


def test_the_bare_handle_with_his_gmail_is_refused_on_a_new_commit():
    """The handle beside his real address is a clone whose user.name was never set, which is the
    case the push helper refuses. A guard that accepted it would pass what push.sh blocks."""
    problems = _identity_problems("Samrudh2006", EMAIL, None)
    assert problems and "noreply" in problems[0]


def test_the_bare_handle_with_githubs_noreply_address_is_his():
    assert _identity_problems("Samrudh2006", "Samrudh2006@users.noreply.github.com", None) == []


def test_the_legacy_names_pass_at_or_before_the_cutoff_and_not_after():
    from scripts.check_commit_identity import LEGACY_UNTIL
    for name in ("Samrudh Dwivedula", "Samrudh", "Samrudh2006"):
        assert _identity_problems(name, EMAIL, LEGACY_UNTIL) == [], name
        assert _identity_problems(name, EMAIL, LEGACY_UNTIL + 1), name


def test_the_canonical_identity_passes_at_any_time():
    assert _identity_problems(NAME, EMAIL, None) == []
    assert _identity_problems(NAME, EMAIL, 4102444800) == []
