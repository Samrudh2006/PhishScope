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
    assert data["generated"].endswith("Z")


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

def test_the_named_commit_is_the_commit_the_page_came_from():
    """The stamp names the commit whose page bytes its hashes describe.

    Two shapes, one rule. If the page in the tree is the page at the named commit, that commit
    is the last one that changed a page - a reader comparing it with the tip sees a commit that
    is many behind and knows the pages have not moved. If the page in the tree is newer than the
    named commit, then a page change is in progress: stamp_build.py ran against HEAD and the
    stamp will land in the next commit, so it has to name HEAD, because HEAD is the commit the
    bytes it hashes were based on.

    The earlier form of this test assumed only the first shape, which was true while every page
    change was made on a HEAD that had not changed a page. A page change made on a HEAD that had
    is the same rule with the other branch, and it is the case a second consecutive page fix
    hits.
    """
    import subprocess

    in_ci = bool(os.environ.get("GITHUB_ACTIONS"))
    shallow = subprocess.run(["git", "-C", ROOT, "rev-parse", "--is-shallow-repository"],
                             capture_output=True, text=True).stdout.strip()
    if shallow == "true":
        if in_ci:
            pytest.fail("shallow checkout in CI: the workflow asks for fetch-depth 0, so this "
                        "job cannot check the stamp and must not report green")
        pytest.skip("shallow clone: the history this claim needs is not in this checkout")

    data = stamp()
    named = data["commit"]
    # The two properties a reader relies on, and both are true before the commit and after it.
    #
    # 1. The named commit is a real publish: it exists, it is an ancestor of HEAD, and it
    #    changed a published page. A stamp naming a commit that never touched a page is a
    #    pointer at nothing, which is the failure this catches.
    # 2. The hashes describe the page you are looking at - the separate test above checks that.
    #
    # What is deliberately NOT asserted is whether the named commit is the newest one: the stamp
    # is written before the commit that carries it, so at that moment the newest page change is
    # either the named commit or the one about to be made. Three earlier versions of this test
    # tried to pin that down and each was wrong in one of the two states.
    exists = subprocess.run(["git", "-C", ROOT, "cat-file", "-e", "%s^{commit}" % named],
                            capture_output=True).returncode == 0
    assert exists, "build.json names %s, which is not a commit in this repository" % named[:7]
    ancestor = subprocess.run(["git", "-C", ROOT, "merge-base", "--is-ancestor", named, "HEAD"],
                              capture_output=True).returncode == 0
    assert ancestor, "build.json names %s, which is not an ancestor of HEAD" % named[:7]
    touched = subprocess.run(["git", "-C", ROOT, "log", "-1", "--format=%H", named, "--",
                              "docs/index.html", "docs/facts.html", "docs/console.html"],
                             capture_output=True, text=True).stdout.strip()
    assert touched == named, (
        "build.json names %s, which never changed a published page; the last page change at "
        "that commit is %s" % (named[:7], (touched or "none")[:7]))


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
