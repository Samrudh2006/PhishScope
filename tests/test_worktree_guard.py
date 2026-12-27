"""The worktree guard must catch what git's stat cache hides, not what git already sees.

A same-length edit with the mtime restored is still reported modified on Linux, because
the ctime changes and cannot be put back. Proving the guard against that edit proves
nothing: git had already noticed, and the guard simply agreed with it.

The state this guard exists for is the one where git reports the file clean. That is
reproducible anywhere with `git update-index --assume-unchanged`, which is what the
sandbox snapshot restore did by accident. This test builds a throwaway repository, puts
it in exactly that state, and requires the guard to fail.
"""

from __future__ import annotations

import os
import subprocess
import sys

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "scripts"))

import check_worktree_matches_index as guard  # noqa: E402


def _git(repo, *args):
    return subprocess.run(["git", "-C", repo] + list(args), capture_output=True, text=True,
                          env={**os.environ, "GIT_AUTHOR_NAME": "t", "GIT_AUTHOR_EMAIL": "t@example.com",
                               "GIT_COMMITTER_NAME": "t", "GIT_COMMITTER_EMAIL": "t@example.com"})


@pytest.fixture()
def repo(tmp_path):
    _git(tmp_path, "init", "-q")
    (tmp_path / "tracked.txt").write_text("value: 15\n", encoding="utf-8")
    _git(tmp_path, "add", "tracked.txt")
    _git(tmp_path, "commit", "-q", "-m", "one")
    return tmp_path


def test_it_catches_an_edit_git_reports_as_clean(repo, monkeypatch):
    _git(repo, "update-index", "--assume-unchanged", "tracked.txt")
    path = repo / "tracked.txt"
    path.write_text("value: 16\n", encoding="utf-8")

    status = _git(repo, "status", "--porcelain", "tracked.txt").stdout.strip()
    assert status == "", "git reported the edit, so this is not the state under test"
    _git(repo, "add", "-A")
    assert _git(repo, "status", "--porcelain", "tracked.txt").stdout.strip() == "", (
        "git add picked the change up, so the commit would carry it and there is nothing to catch")

    monkeypatch.setattr(guard, "ROOT", str(repo))
    assert guard.main([]) == 1


def test_it_passes_on_a_clean_repository(repo, monkeypatch):
    monkeypatch.setattr(guard, "ROOT", str(repo))
    assert guard.main([]) == 0


def test_a_line_ending_change_alone_is_not_caught(repo, monkeypatch):
    """The stated cost of normalising: CRLF is not content for this guard."""
    path = repo / "tracked.txt"
    path.write_bytes(path.read_bytes().replace(b"\n", b"\r\n"))
    monkeypatch.setattr(guard, "ROOT", str(repo))
    assert guard.main([]) == 0
