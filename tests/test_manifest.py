"""Numbers that live in prose must match the numbers the pipeline produces.

The README quotes the corpus size, the split sizes and the held-out row count.
Each of those also exists in ``eval/corpus_manifest.json`` and in
``eval/results/metrics.json``. Nothing used to compare them, which is how a
stale 4,925 survived next to a live 5,116.
"""

from __future__ import annotations

import json
import os
import re

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)


def _manifest():
    with open(os.path.join(ROOT, "eval", "corpus_manifest.json"), "r", encoding="utf-8") as fh:
        return json.load(fh)


def _metrics():
    with open(os.path.join(ROOT, "eval", "results", "metrics.json"), "r", encoding="utf-8") as fh:
        return json.load(fh)


def _readme():
    with open(os.path.join(ROOT, "README.md"), "r", encoding="utf-8") as fh:
        return fh.read()


def test_manifest_totals_match_the_rows():
    manifest = _manifest()
    totals = manifest["totals"]
    assert totals["messages"] == len(manifest["messages"])
    assert totals["dev"] + totals["test"] == totals["messages"]
    assert totals["phishing"] + totals["ham"] + totals["spam"] == totals["messages"]
    for name, source in manifest["sources"].items():
        if source.get("present"):
            assert source["total"] == source["dev"] + source["test"], name


def test_manifest_test_rows_match_metrics():
    manifest = _manifest()
    pooled = _metrics()["test_pooled"]
    assert pooled["n"] == manifest["totals"]["test"]
    assert pooled["phishing"] == sum(1 for r in manifest["messages"]
                                     if r["split"] == "test" and r["label"] == "phishing")
    assert pooled["ham"] == sum(1 for r in manifest["messages"]
                                if r["split"] == "test" and r["label"] == "ham")
    assert pooled["spam"] == sum(1 for r in manifest["messages"]
                                 if r["split"] == "test" and r["label"] == "spam")


def test_readme_quotes_the_live_corpus_and_split():
    totals = _manifest()["totals"]
    readme = _readme()
    assert f"{totals['messages']:,} real messages" in readme, "corpus size in README is stale"
    split = f"{totals['dev']:,} dev / {totals['test']:,} test"
    assert split in readme, f"README does not state the live split ({split})"


def test_readme_headline_row_count_matches_metrics():
    pooled = _metrics()["test_pooled"]
    readme = _readme()
    match = re.search(r"Messages \(`test_pooled\.n`\) \| ([\d,]+)", readme)
    assert match, "README has no test_pooled.n row"
    assert int(match.group(1).replace(",", "")) == pooled["n"]
