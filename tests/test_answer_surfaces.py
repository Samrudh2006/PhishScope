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
    assert f"{numbers['recall']:.3f}" in data["description"]
    assert f"{numbers['f1']:.3f}" in data["description"]
    assert f"{100 * numbers['ham_fp']:.2f}%" in data["description"]
    assert data.get("isBasedOn"), "JSON-LD lost its isBasedOn link"


def test_facts_page_has_software_application_json_ld():
    import json
    html = _read("facts.html")
    match = re.search(r'<script type="application/ld\+json">(.*?)</script>', html, re.S)
    assert match, "facts page head has no JSON-LD block"
    data = json.loads(match.group(1))
    assert data["@type"] == "SoftwareApplication"
    assert data["name"] == "PhishScope"
    assert data["url"].startswith("https://samrudh2006.github.io/PhishScope")


def test_facts_page_and_readme_agree_on_the_headline_numbers():
    numbers = _numbers()
    readme = open(os.path.join(ROOT, "README.md"), "r", encoding="utf-8").read()
    assert f"{numbers['f1']:.3f}" in readme
    assert f"{100 * numbers['ham_fp']:.2f}%".replace(".00%", ".0%") in readme or \
           f"{100 * numbers['ham_fp']:.2f}%" in readme


def test_cross_corpus_figures_are_not_zeros():
    """A key mismatch once rendered every cross-corpus cell as 0.000."""
    import json
    cross = json.load(open(os.path.join(ROOT, "eval", "results", "cross_corpus.json")))
    text = _read("facts.html")
    for key in ("pot_to_nazario", "nazario_to_pot"):
        f1 = cross[key]["test"]["f1"]
        assert f"{f1:.3f}" in text, f"{key} F1 missing from the facts page"
    section = text.split("Cross-corpus")[1].split("</table>")[0]
    assert "0.000" not in section, "cross-corpus table rendered zeros"


def test_external_validation_page_matches_its_json():
    """The external numbers live in one JSON; the page and README quote it."""
    import json
    ext = json.load(open(os.path.join(ROOT, "eval", "results", "external_urls.json")))
    page = open(os.path.join(ROOT, "docs", "EXTERNAL.md"), "r", encoding="utf-8").read()
    readme = open(os.path.join(ROOT, "README.md"), "r", encoding="utf-8").read()
    recall = f"{100 * ext['phishing']['flag_rate']:.1f}%"
    fpr = f"{100 * ext['benign']['flag_rate']:.1f}%"
    for text, name in ((page, "EXTERNAL.md"), (readme, "README.md")):
        assert recall in text, f"{name} does not quote the phishing flag rate"
        assert fpr in text, f"{name} does not quote the benign flag rate"
    assert str(ext["datasets"]["phishing"]["available"]) in page
