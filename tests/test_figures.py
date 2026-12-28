"""The published figures: every number with the file and key it comes from.

A citation used to point at a commit, which stops being a useful gate the moment history is
rewritten or a clone is shallow. results/figures.json is the gate: each entry names a file and
a key inside it, and the guard resolves the key and compares. These tests hold the schema, the
check, and the fact that a wrong published value is caught.
"""

from __future__ import annotations

import json
import os
import subprocess
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PUBLISHED = os.path.join(ROOT, "results", "figures.json")


def _figures() -> dict:
    with open(PUBLISHED, encoding="utf-8") as fh:
        return json.load(fh)


def test_every_published_value_matches_its_file():
    result = subprocess.run([sys.executable, os.path.join(ROOT, "scripts", "render_figures.py"),
                             "--check"], cwd=ROOT, capture_output=True, text=True)
    assert result.returncode == 0, result.stdout + result.stderr


def test_every_figure_names_its_file_keys_and_note():
    for figure in _figures()["figures"]:
        for field in ("name", "value", "file", "keys", "note"):
            assert figure.get(field), f"{figure.get('name')!r} has no {field}"
        assert os.path.exists(os.path.join(ROOT, figure["file"])), figure["file"]
        assert isinstance(figure["keys"], list) and figure["keys"]


def test_the_file_is_generated_and_says_what_it_is_for():
    document = _figures()
    assert document["tool"] == "phishscope"
    assert "provenance" in document["_comment"]
    assert len(document["figures"]) >= 12, "a short list is a list that stopped being maintained"


def test_a_wrong_published_value_is_caught():
    """The proof the hub asks for: publish a value the file does not support, expect red."""
    original = open(PUBLISHED, encoding="utf-8").read()
    try:
        document = json.loads(original)
        document["figures"][0]["value"] = "9,999"
        with open(PUBLISHED, "w", encoding="utf-8") as fh:
            json.dump(document, fh, indent=1)
        result = subprocess.run([sys.executable, os.path.join(ROOT, "scripts", "render_figures.py"),
                                 "--check"], cwd=ROOT, capture_output=True, text=True)
        assert result.returncode == 1
        assert "publishes 9,999" in result.stderr
    finally:
        with open(PUBLISHED, "w", encoding="utf-8") as fh:
            fh.write(original)
