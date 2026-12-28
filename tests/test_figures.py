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


def test_the_hub_labels_that_differ_are_mapped_not_renamed():
    """The hub names three figures differently. A hub_name is a mapping to the same value; if
    one ever maps to a figure whose value disagrees with the hub's, that is a real conflict and
    it belongs in the open, not renamed away."""
    figures = {f["name"]: f for f in _figures()["figures"]}
    for name, hub in (("Held-out messages", "Held-out test messages"),
                      ("Ham flagged", "Ham false positive rate"),
                      ("Deployed cutoff", "Deployed cutoff")):
        assert name in figures, name
        assert figures[name].get("hub_name") == hub, (name, figures[name].get("hub_name"))
    hubs = [f["hub_name"] for f in _figures()["figures"] if f.get("hub_name")]
    assert len(hubs) == len(set(hubs)), hubs


def test_the_per_source_figures_agree_with_the_committed_csv():
    """figures.json cites eval/results/per_source.json; the CSV is what the charts and the page
    read. Two representations of one measurement have to agree, or a citation can be right about
    a file nobody publishes."""
    import csv

    with open(os.path.join(ROOT, "eval", "results", "per_source.json"), encoding="utf-8") as fh:
        keyed = json.load(fh)
    with open(os.path.join(ROOT, "eval", "results", "per_source_test.csv"),
              encoding="utf-8", newline="") as fh:
        rows = {row["source"]: row for row in csv.DictReader(fh)}
    assert set(keyed) == set(rows), (set(keyed) ^ set(rows))
    for source, row in rows.items():
        assert keyed[source]["n"] == int(row["n"]), source
        assert abs(keyed[source]["recall"] - float(row["recall"])) < 1e-9, source


def test_the_deployed_cutoff_is_the_integer_the_evaluator_uses():
    """The hub's label is "Deployed cutoff", so the figure has to be the cutoff the shipped
    verdict applies, not the model's float boundary."""
    import math
    from phishscope.evaluate import flag_threshold

    figures = {f["name"]: f for f in _figures()["figures"]}
    with open(os.path.join(ROOT, "phishscope", "weights.json"), encoding="utf-8") as fh:
        thresholds = json.load(fh)["thresholds"]
    assert figures["Deployed cutoff"]["value"] == str(flag_threshold(thresholds))
    assert flag_threshold(thresholds) == math.ceil(float(thresholds["malicious"]))
