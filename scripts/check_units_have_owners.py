#!/usr/bin/env python3
"""Every number with a unit in the served page's prose has an owner.

The class this covers: a figure typed into a sentence, which no page guard reads because
no guard knows which sentence it is in. Six timing figures were found that way tonight, one
per recapture, and "find them by recapture" is not a method - a recapture finds the ones
that happen to move.

So this reads the page's text nodes (not its markup, not its styles), pulls out every number
followed by a unit, and requires each one to be either a value a generator renders or an
entry in ALLOWED below with the file that measures it. Hunting " ms" by hand finds the
instances you thought of; this finds the rest.

    python3 scripts/check_units_have_owners.py
"""

from __future__ import annotations

import json
import os
import re
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "scripts"))

from published_numbers import values  # noqa: E402

PAGE = os.path.join(ROOT, "docs", "index.html")
FIGURES = os.path.join(ROOT, "results", "figures.json")

# A number with a unit that is legitimately typed, with the file that measures it. Every
# entry is a sentence a generator does not write, so it is checked here by hand once and
# then cannot silently drift to a number no file produces.
ALLOWED = {
    # engine_ready_ms in eval/results/console_browser.json, rounded in the sentence
    "2.35 s": "eval/results/console_browser.json engine_ready_ms 2346",
    # analysis_ms for the bundled sample, same file: the sentence says the demo scored it in 6 ms
    "6 ms": "eval/results/console_browser.json analysis_ms 6",
    # The ablation's modern_ham column is a rate per view, stored as a fraction; the comparison
    # table states the percentage, which no generator writes into the page.
    "75.2 %": "eval/results/baseline_ablation.json modern_ham_false_positive_rate.full 0.7522",
    "26.7 %": "eval/results/baseline_ablation.json modern_ham_false_positive_rate.body 0.2668",
    # The cross-corpus row states the bootstrap interval and the point estimate in prose. Both
    # are measured; neither is written by a generator into that cell, so they are named here.
    "10.4 %": "eval/results/cross_corpus.json pot_to_nazario.bootstrap.recall_at_fpr_1pct[0] 0.1043",
    "19.1 %": "eval/results/cross_corpus.json pot_to_nazario.bootstrap.recall_at_fpr_1pct[1] 0.1913",
    "2.1 %": "eval/results/cross_corpus.json nazario_to_pot.bootstrap.recall_at_fpr_1pct[0] 0.0212",
    "4.6 %": "eval/results/cross_corpus.json nazario_to_pot.bootstrap.recall_at_fpr_1pct[1] 0.046",
    "13.0 %": "eval/results/calibration.json pot_to_nazario.recall_at_fpr_1pct 0.1304",
    "3.4 %": "eval/results/calibration.json nazario_to_pot.recall_at_fpr_1pct 0.0343",
    # The interval beside the weakest ham slice: six messages out of seventy, so the point
    # estimate on its own reads as more than the data supports. Both bounds come from the row.
    "4.0 %": "eval/results/per_source_test.csv spamassassin_hard_ham fp_rate_ci_low 0.0399",
    "17.5 %": "eval/results/per_source_test.csv spamassassin_hard_ham fp_rate_ci_high 0.1747",
    # A confidence level, not a measurement: the page says which interval it is quoting.
    "95 %": "a confidence level: 'the 95% Wilson interval' names the interval, not a figure",
}

UNITS = re.compile(r"(\d[\d,]*(?:\.\d+)?)\s?(ms|s|%|KB|MB)(?![\w])")


def prose(path: str) -> str:
    """The page's text, twice: tags replaced by a space and by nothing.

    Both passes are needed. A unit in its own element - "0.95<span>%</span>" - only reads as
    a unit when the tags vanish entirely, and a number and unit in different sentences only
    stay separate when the tags leave a space. Reading one pass finds the instances you
    thought of.
    """
    with open(path, encoding="utf-8") as fh:
        page = fh.read()
    page = re.sub(r"<style.*?</style>", " ", page, flags=re.S)
    page = re.sub(r"<script.*?</script>", " ", page, flags=re.S)
    return re.sub(r"<[^>]+>", " ", page) + "\n" + re.sub(r"<[^>]+>", "", page)


# The two prose-heavy files, ratcheted rather than gated. Most of their unmatched numbers
# are records of a change ("1.76% -> 1.63%"), which are true forever and must not be
# rewritten; separating a record from a present-tense claim by regex is not something I can
# do honestly, so the count is capped instead and lowering it is a commit.
RATCHET = {
    # The served page is gated, not ratcheted: every number with a unit on it is either a value a
    # generator renders or an entry in ALLOWED above. The cap is zero because the claim in the
    # docstring is that the page is fully owned, and a cap of twenty made that claim false.
    os.path.join(ROOT, "docs", "index.html"): 0,
    os.path.join(ROOT, "docs", "EXTERNAL.md"): 58,
    os.path.join(ROOT, "README.md"): 50,
}


# A change row records a move ("1.76% -> 1.63%") and is true forever; its numbers are history,
# not claims about today, so they are not counted against the cap. The same rule the ham-count
# check uses, for the same reason: a record must not be rewritten to keep a check green.
HISTORY = ("->", "\u2192")


def unowned_in(text: str, owned_numbers: set) -> list[str]:
    out = []
    text = "\n".join(line for line in text.splitlines()
                     if not any(mark in line for mark in HISTORY))
    for match in UNITS.finditer(text):
        hit = match.group(1) + " " + match.group(2)
        if hit in ALLOWED:
            continue
        if match.group(1).replace(",", "").rstrip("%") in owned_numbers:
            continue
        out.append(hit)
    return out


def main() -> int:
    owned = list(values().values())
    if os.path.exists(FIGURES):
        with open(FIGURES, encoding="utf-8") as fh:
            owned += [row["value"] for row in json.load(fh)["figures"]]
    # "0.95%" and "0.95 %" are the same claim: the unit may sit inside the value or in its
    # own element, so the comparison is on the number, not on the rendered string.
    owned_numbers = {str(value).replace(",", "").split()[0].rstrip("%")
                     for value in owned if str(value).strip()}

    hits = [m.group(1) + " " + m.group(2) for m in UNITS.finditer(prose(PAGE))]
    unowned = []
    for hit in hits:
        if hit in ALLOWED:
            continue
        number = hit.split()[0].replace(",", "").rstrip("%")
        if number in owned_numbers:
            continue
        unowned.append(hit)

    problems = []
    for path, ceiling in RATCHET.items():
        if path.endswith(".html"):
            # The page's raw text is mostly CSS and markup: "padding:0 28px" and a font-size list
            # both read as numbers with a unit there. The page's prose is what the docstring
            # claims is owned, so that is what the count reads - the same reading the guard
            # already does above, rather than a second, looser one beside it.
            text = prose(path)
        else:
            with open(path, encoding="utf-8") as fh:
                text = fh.read()
        stray = sorted(set(unowned_in(text, owned_numbers)))
        found = len(stray)
        if found > ceiling:
            # Name them. A guard that reports a count and not the item leaves the reader to
            # hunt through the page for something the guard already knew.
            problems.append("%s: %d number(s) with a unit have no owner, the cap is %d - a new "
                            "typed figure was added, or one that was generated stopped being: %s"
                            % (os.path.relpath(path, ROOT), found, ceiling, ", ".join(stray[:8])))
    if not hits:
        print("FAIL the served page's prose carries no number with a unit: either the page lost "
              "its figures or this guard stopped reading them, and neither is a pass")
        return 1
    if problems:
        for problem in problems:
            print("units: " + problem, file=sys.stderr)
        return 1
    print("units: the page's prose is fully owned; docs/EXTERNAL.md and README.md are within "
          "their caps (%s)" % ", ".join("%s %d" % (os.path.relpath(p, ROOT), c)
                                        for p, c in RATCHET.items()))
    print("units: %d number(s) with a unit across the three pages, every one generated, allowed "
          "with a source, or inside a cap" % (len(hits) + sum(
              len(UNITS.findall(open(p, encoding="utf-8").read())) for p in RATCHET
              if os.path.abspath(p) != os.path.abspath(PAGE))))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
