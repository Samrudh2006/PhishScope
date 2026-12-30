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
    "3.3 s": "eval/results/console_browser.json engine_ready_ms 3285",
}

UNITS = re.compile(r"(\d[\d,]*(?:\.\d+)?)\s?(ms|s|%|KB|MB)\b")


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

    if unowned:
        print("units: %d number(s) with a unit in the page's prose have no owner:" % len(unowned),
              file=sys.stderr)
        for hit in sorted(set(unowned)):
            print("  %s - not a generated value and not in ALLOWED" % hit, file=sys.stderr)
        return 1
    print("units: all %d number(s) with a unit in the page's prose are generated or allowed with "
          "a source" % len(hits))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
