#!/usr/bin/env python3
"""Every page published must be reachable from another page, or it should not be published.

docs/ is served as the site, so a file left in it is a page a reader can land on by URL even if
nothing links to it. docs/index.new.html was exactly that: an orphan draft, unreferenced, still
carrying 5,116 messages and a cutoff of 47 from before the refit, live at
/PhishScope/index.new.html for anyone who guessed the name.

    python3 scripts/check_orphan_pages.py

index.html is the entry point and needs no inbound link. Everything else must be named by at
least one other page in docs/, or by the README.
"""

from __future__ import annotations

import argparse
import os
import re
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
ENTRY = "index.html"


def pages(docs: str) -> list[str]:
    return sorted(name for name in os.listdir(docs) if name.endswith(".html"))


def referenced(name: str, corpus: dict[str, str]) -> list[str]:
    """Which files name this page, as a link or a src, rather than as their own filename."""
    pattern = re.compile(r"""(?:href|src)\s*=\s*["']\.?/?%s(?:[?#"']|$)""" % re.escape(name))
    return [source for source, text in corpus.items() if source != name and pattern.search(text)]


def main(argv=None) -> int:
    parser = argparse.ArgumentParser()
    # --repo lets a failure case publish an orphan in a throwaway site rather than in this one:
    # a page added here would have to be deleted again, and a deletion that misses leaves a
    # published page nobody meant to ship.
    parser.add_argument("--repo", default=ROOT)
    args = parser.parse_args(argv)
    docs = os.path.join(args.repo, "docs")
    corpus = {}
    for name in pages(docs):
        with open(os.path.join(docs, name), encoding="utf-8") as fh:
            corpus[name] = fh.read()
    readme_path = os.path.join(args.repo, "README.md")
    if os.path.exists(readme_path):
        with open(readme_path, encoding="utf-8") as fh:
            corpus["README.md"] = fh.read()

    problems = []
    checked = 0
    for name in pages(docs):
        if name == ENTRY:
            continue
        checked += 1
        sources = referenced(name, corpus)
        if not sources:
            problems.append("%s is published at /%s but no page links to it" % (name, name))
    if problems:
        for problem in problems:
            print("ORPHAN: " + problem, file=sys.stderr)
        return 1
    print("%d published page(s) besides %s, each linked from at least one other file"
          % (checked, ENTRY))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
