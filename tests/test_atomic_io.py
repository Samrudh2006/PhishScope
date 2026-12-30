"""A killed write must leave the old file, not half of the new one.

The state that ships: a page truncated at 60% still draws its header and has lost its footer and
its console script. It renders, it carries numbers, and nothing says the tail is missing. The
mutation here is the kill itself - os.replace never runs - so the test asserts the property that
matters rather than the implementation.
"""

from __future__ import annotations

import os
import sys

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from phishscope import atomic_io  # noqa: E402


def test_a_write_that_dies_before_the_replace_leaves_the_old_file(tmp_path, monkeypatch):
    target = tmp_path / "page.html"
    target.write_text("<html>old</html>\n", encoding="utf-8")

    def dies(src, dst):
        raise OSError("killed before the rename")

    monkeypatch.setattr(atomic_io.os, "replace", dies)
    with pytest.raises(OSError):
        atomic_io.write_text(str(target), "<html>new</html>\n")

    assert target.read_text(encoding="utf-8") == "<html>old</html>\n"
    leftovers = [p for p in os.listdir(tmp_path) if p.startswith(".atomic-")]
    assert leftovers == [], leftovers


def test_a_normal_write_replaces_the_file(tmp_path):
    target = tmp_path / "page.html"
    target.write_text("old\n", encoding="utf-8")
    atomic_io.write_text(str(target), "new\n")
    assert target.read_text(encoding="utf-8") == "new\n"
    assert [p for p in os.listdir(tmp_path) if p.startswith(".atomic-")] == []


def test_a_truncated_page_is_rejected_and_the_real_one_passes():
    """Derived from the committed page: cut it where a killed run would."""
    sys.path.insert(0, os.path.join(ROOT, "scripts"))
    import check_page_complete  # noqa: E402  - the guard under test
    path = os.path.join(ROOT, "docs", "index.html")
    data = open(path, "rb").read()
    terminator, floor = check_page_complete.PAGES["docs/index.html"]
    assert check_page_complete.page_problems(data, "docs/index.html", terminator, floor) == []
    # Two ways a killed run leaves a page: cut short above the floor (the tail is missing) and
    # cut short below it (the page is too small to be the real one).
    half = check_page_complete.page_problems(data[: len(data) // 2], "docs/index.html",
                                             terminator, floor)
    assert half and "tail is missing" in half[0], half
    small = check_page_complete.page_problems(data[: floor - 1], "docs/index.html",
                                              terminator, floor)
    assert small and "truncated page" in small[0], small
