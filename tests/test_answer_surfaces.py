"""The answer-engine surfaces must be generated, current, and consistent.

`docs/llms.txt` and `docs/facts.html` quote the measured numbers, so they are
generated from `eval/results/*` by `scripts/build_facts.py`. This test fails if
either file was edited by hand or left behind after a measurement change, which
is the same drift the README manifest guard catches.
"""

from __future__ import annotations

import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, ROOT)

from scripts.build_facts import facts_html, llms_txt, load_numbers  # noqa: E402


def _numbers():
    return load_numbers(os.path.join(ROOT, "eval", "results"),
                        os.path.join(ROOT, "eval", "corpus_manifest.json"))


def _read(name):
    with open(os.path.join(ROOT, "docs", name), "r", encoding="utf-8") as fh:
        return fh.read()


def test_llms_txt_is_current():
    assert _read("llms.txt") == llms_txt(_numbers()), (
        "docs/llms.txt is stale - run python3 scripts/build_facts.py")


def test_facts_page_is_current():
    assert _read("facts.html") == facts_html(_numbers()), (
        "docs/facts.html is stale - run python3 scripts/build_facts.py")


def test_facts_quotes_the_live_numbers():
    numbers = _numbers()
    text = _read("llms.txt") + _read("facts.html")
    assert f"{numbers['n']:,}" in text
    assert f"{numbers['precision']:.3f}" in text
    assert f"{numbers['f1']:.3f}" in text
    assert f"{100 * numbers['modern_rate']:.2f}%" in text


def test_console_head_has_software_application_json_ld():
    import json
    html = _read("index.html")
    match = re.search(r'<script type="application/ld\+json">(.*?)</script>', html, re.S)
    assert match, "console head has no JSON-LD block"
    data = json.loads(match.group(1))
    assert data["@type"] == "SoftwareApplication"
    assert data["name"] == "PhishScope"
    assert data["url"].startswith("https://samrudh2006.github.io/PhishScope")
    numbers = _numbers()
    assert f"{numbers['precision']:.3f}" in data["description"]


def test_facts_page_and_readme_agree_on_the_headline_numbers():
    numbers = _numbers()
    readme = open(os.path.join(ROOT, "README.md"), "r", encoding="utf-8").read()
    assert f"{numbers['f1']:.3f}" in readme
    assert f"{100 * numbers['ham_fp']:.2f}%".replace(".00%", ".0%") in readme or \
           f"{100 * numbers['ham_fp']:.2f}%" in readme
