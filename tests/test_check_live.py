"""The live-page guard has to fail on a stale deploy and stay quiet when it cannot know.

A guard that compares the served page to the committed one is only worth having if it
rejects a served page that differs, and only usable if it does not go red during the
minute Pages takes to deploy. Both halves are tested here, because the second is the
one that decides whether anyone keeps reading the output.
"""

from __future__ import annotations

import os
import sys
import time

import pytest

sys.path.insert(0, os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "scripts"))
import check_live  # noqa: E402

HERE = os.path.dirname(os.path.abspath(__file__))
COMMITTED = os.path.join(HERE, "..", "docs", "facts.html")


def _run(monkeypatch, served: str | None, *, changed_ago: int = 3600, require: bool = False):
    with open(COMMITTED, encoding="utf-8") as handle:
        committed = handle.read()
    monkeypatch.setattr(check_live, "_fetch", lambda url, timeout=20: served)
    monkeypatch.setattr(check_live, "_page_commit", lambda page: ("a" * 40, int(time.time()) - changed_ago))
    argv = ["check_live.py", "--page", "facts.html"]
    if require:
        argv.append("--require")
    monkeypatch.setattr(sys, "argv", argv)
    return check_live.main()  # argv comes from sys.argv, which the test sets above


def test_a_matching_served_page_passes(monkeypatch):
    with open(COMMITTED, encoding="utf-8") as handle:
        committed = handle.read()
    assert _run(monkeypatch, committed) == 0


def _alter_a_visible_number(page: str) -> str:
    """Change a number the guard actually reads, not one inside a script block."""
    number = check_live._fingerprint(page)[0]
    return page.replace(">" + number, ">" + number[:-1] + "9", 1)


def test_a_changed_number_in_the_served_page_fails(monkeypatch):
    with open(COMMITTED, encoding="utf-8") as handle:
        committed = handle.read()
    assert _run(monkeypatch, _alter_a_visible_number(committed)) == 1


def test_a_served_page_with_the_result_rows_stripped_fails(monkeypatch):
    with open(COMMITTED, encoding="utf-8") as handle:
        committed = handle.read()
    stripped = committed.split("<table")[0] + "</body></html>"
    assert _run(monkeypatch, stripped) == 1


def test_a_failed_fetch_is_unverified_rather_than_a_failure(monkeypatch):
    """Unverified has its own answer: 2, not 0 and not 1.

    It used to be 0, and the landing path reads 0 as "the served page matches this commit" - so a
    fetch failure printed a match for a page the check never saw. 1 would be wrong the other way:
    a site that is briefly unreachable is not a page that disagrees with the commit. 2 is what
    argparse returns for a bad flag, so the cannot-decide answer is 3, as it is in the rest of
    the fleet.
    """
    assert _run(monkeypatch, None) == 3


def test_a_page_that_changed_inside_the_deploy_window_is_unverified(monkeypatch):
    """Cannot decide, which is 3 - not 0.

    It returned 0 for a while, and 0 is the sentence "the served page matches this commit": a
    push build that ran inside the deploy window reported a match for a page it had not seen.
    CI's live job treats 3 as a warning, so the push still does not fail on the deploy's timing.
    """
    with open(COMMITTED, encoding="utf-8") as handle:
        committed = handle.read()
    assert _run(monkeypatch, _alter_a_visible_number(committed), changed_ago=30) == 3


def test_require_turns_the_deploy_window_off(monkeypatch):
    with open(COMMITTED, encoding="utf-8") as handle:
        committed = handle.read()
    assert _run(monkeypatch, _alter_a_visible_number(committed), changed_ago=30, require=True) == 1
