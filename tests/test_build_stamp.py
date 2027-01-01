"""The served page must name the build it came from, and the name must be true.

docs/build.json is published at /build.json. A checker fetches it, compares page_sha256 with the
HTML it received, and knows whether it is looking at the current deploy instead of arguing about
it. That only works while the stamp matches the page, so this fails when the page moves and the
stamp does not.
"""

from __future__ import annotations

import hashlib
import json
import os
import re

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
STAMP = os.path.join(ROOT, "docs", "build.json")
PAGE = os.path.join(ROOT, "docs", "index.html")


def stamp() -> dict:
    with open(STAMP, encoding="utf-8") as fh:
        return json.load(fh)


def test_the_stamp_names_a_commit():
    data = stamp()
    assert re.fullmatch(r"[0-9a-f]{40}", data["commit"]), data.get("commit")
    assert data["short"] == data["commit"][:7]
    assert data["stamped_at"].endswith("Z")


def test_the_stamp_matches_the_page_it_names():
    with open(PAGE, "rb") as fh:
        actual = hashlib.sha256(fh.read()).hexdigest()
    assert stamp()["page_sha256"] == actual, (
        "docs/index.html changed after the stamp was written: run scripts/stamp_build.py and "
        "commit docs/build.json in the same deploy")


def test_the_page_shows_the_build_to_a_reader():
    with open(PAGE, encoding="utf-8") as fh:
        html = fh.read()
    assert "build.json" in html, "the page does not read its own build stamp"

def test_the_named_commit_is_the_previous_publish():
    """The stamp names a commit, and the claim is specific: the previous one that touched a page.

    A reader comparing it with the tip sees a commit that is many behind and concludes the
    deploy is stale. It is not - the pages have not moved - and this test is what makes the
    difference checkable rather than a matter of trust.

    "Previous", not "last": a page and its stamp now land in one commit, so for the commit
    that changes a page the last page-changing commit IS itself, which a stamp inside it
    cannot name without an amend. The claim that stays true is the one below - the named
    commit is the last page-changing commit before the commit carrying the stamp - and the
    hashes in `files` describe the page you are looking at, which is what a reader uses.
    """
    import subprocess

    import pytest

    shallow = subprocess.run(["git", "-C", ROOT, "rev-parse", "--is-shallow-repository"],
                             capture_output=True, text=True).stdout.strip()
    # Three cases, and nothing else is a case:
    #   deep history in CI      -> compute the claim and check it
    #   shallow history in CI   -> fail: the workflow asks for fetch-depth 0, so a shallow
    #                              checkout means the workflow lost it and the claim went blind
    #   shallow history locally -> skip with the reason: a fresh --depth 1 clone is not a fault
    # A skip in CI would keep the job green while the stamp went unchecked, which is the same
    # "green while blind" the third answer exists to prevent, reached from the other side.
    import os

    in_ci = bool(os.environ.get("GITHUB_ACTIONS"))
    if shallow == "true":
        if in_ci:
            pytest.fail("shallow checkout in CI: the workflow asks for fetch-depth 0, so this "
                        "job cannot check the stamp and must not report green")
        # A shallow clone answers HEAD for every path, so the claim cannot be computed here.
        # Saying so is the third answer: not "the stamp is right", not "the stamp is wrong", but
        # "this checkout cannot see the history that decides it".
        pytest.skip("shallow clone: the history this claim needs is not in this checkout")

    data = stamp()
    head = subprocess.run(["git", "-C", ROOT, "rev-parse", "HEAD"],
                          capture_output=True, text=True).stdout.strip()
    recent = subprocess.run(
        ["git", "-C", ROOT, "log", "-2", "--format=%H", "--",
         "docs/index.html", "docs/facts.html", "docs/console.html"],
        capture_output=True, text=True).stdout.split()
    assert recent, "git log found no commit that changed a page"
    if recent[0] == head:
        # HEAD carries the stamp and the page, which is the rule: the commit it names is
        # the publish before this one.
        assert len(recent) > 1, (
            "the commit carrying the stamp is the only one that ever changed a page, so it "
            "cannot name a previous publish")
        expected = recent[1]
    else:
        expected = recent[0]
    assert data["commit"] == expected, (
        "build.json names %s; the previous commit that changed a page is %s"
        % (data["commit"][:7], expected[:7]))

def test_a_shallow_clone_refuses_to_stamp(tmp_path):
    """The stamp is a claim about history, so a clone that cannot see it has to say so.

    A truncated clone answers `git log -- pages` with the clone boundary, which is a real commit
    and the wrong one. The working copy of the script is copied into the clone because the clone
    is taken from the last commit, and the point is to test the code in the tree.
    """
    import shutil
    import subprocess
    import sys

    clone = tmp_path / "shallow"
    made = subprocess.run(["git", "clone", "-q", "--depth", "1", "file://" + ROOT, str(clone)],
                          capture_output=True, text=True)
    assert made.returncode == 0, made.stderr
    shallow = subprocess.run(["git", "-C", str(clone), "rev-parse", "--is-shallow-repository"],
                             capture_output=True, text=True).stdout.strip()
    assert shallow == "true", "the clone this test made is not shallow, so it proves nothing"
    shutil.copy(os.path.join(ROOT, "scripts", "stamp_build.py"),
                str(clone / "scripts" / "stamp_build.py"))
    run = subprocess.run([sys.executable, "scripts/stamp_build.py"], cwd=str(clone),
                         capture_output=True, text=True)
    assert run.returncode != 0, "a shallow clone stamped a commit it cannot justify"
    assert "shallow" in (run.stdout + run.stderr), run.stdout + run.stderr
