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
