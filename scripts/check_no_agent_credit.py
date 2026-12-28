#!/usr/bin/env python3
"""No page, report or message may tell a reader an agent produced the output.

His rule: his projects carry his name, and no agent or model name goes on the work. On a
commit that means the author and committer fields. On a page it means the copy: a sentence
that says an agent scored the message, held the key or wrote the report tells a reader the
evidence came from somewhere they cannot audit, on a tool whose whole argument is that the
evidence can be audited.

What this checks is authorship, not vocabulary. "User-Agent" is an HTTP header, llms.txt is
a file convention, and a brand list that contains a model vendor's domain is detection data.
Each of those is allowed below with its reason, and the scan runs on the text after the
allowed forms are removed, so an allowance cannot also cover a sentence beside it.

    python3 scripts/check_no_agent_credit.py            # the default: report and fail
    python3 scripts/check_no_agent_credit.py --verbose  # print every allowed hit too
"""

from __future__ import annotations

import argparse
import os
import re
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

# What a reader sees. Source that only a developer reads (scripts/, tests/) is out of
# scope: a variable called llms_txt is not a sentence anyone is told.
SURFACES = [
    "README.md",
    "docs/index.html",
    "docs/facts.html",
    "docs/console.html",
    "docs/llms.txt",
    "docs/METHOD.md",
    "docs/WALKTHROUGH.md",
    "docs/ATTACK-MATRIX.md",
    "docs/FALSE-POSITIVES.md",
    "phishscope/report.py",
    "phishscope/cli.py",
    "phishscope/export.py",
    "phishscope/explain.py",
]

# Word boundaries on both sides of every alternative. Without them "holds both a" reads as
# "holds" plus "bot", and a guard that cries wolf on the word "both" is one nobody keeps.
AGENT_WORDS = (r"\b(agent|agents|instinct|claude|copilot|chatgpt|gpt|llm|llms|assistant|bot|bots|"
               r"language model)\b")
PRODUCER_VERBS = (r"\b(generated|written|produced|authored|created|built|prepared|made|drafted|"
                  r"automated|maintained|scored|analysed|analyzed|computed|checked|reviewed|"
                  r"verified|signed|sealed|held|holds|holding|run|ran|executed)\b")

# A producer verb within a short window of an agent word, in either order.
CREDIT = [
    re.compile(PRODUCER_VERBS + r"\W+(?:\w+\W+){0,4}?" + AGENT_WORDS, re.I),
    re.compile(AGENT_WORDS + r"\W+(?:\w+\W+){0,4}?" + PRODUCER_VERBS, re.I),
    re.compile(r"automated\s+by", re.I),
]

# Forms that are technical, not authorship. Each is removed before the scan, with the
# reason it is here, so the allowance is reviewable rather than a blanket exemption.
ALLOWED = [
    (re.compile(r"User-Agent", re.I), "an HTTP header the tool sends"),
    (re.compile(r"\bllms?\.txt\b", re.I), "the llms.txt file convention and links to it"),
    (re.compile(r'"anthropic":\s*\("anthropic\.com",\s*"claude\.ai"\)'),
     "brand domains, used to detect lookalike domains"),
    (re.compile(r"no agent, bot or[^.]*\."), "the identity rule itself, stated in the README"),
]


def surfaces() -> list[tuple[str, str]]:
    found = []
    for relative in SURFACES:
        path = os.path.join(ROOT, relative)
        if os.path.exists(path):
            with open(path, encoding="utf-8", errors="replace") as fh:
                found.append((relative, fh.read()))
    return found


def scan(text: str) -> tuple[str, list[str]]:
    """Return the text with allowed forms blanked, and the reasons that were used."""
    used = []
    for pattern, reason in ALLOWED:
        if pattern.search(text):
            used.append(reason)
            text = pattern.sub(" ", text)
    return text, used


def credits_in(text: str) -> list[str]:
    """Every sentence in one piece of text that credits an agent, for the tests to use."""
    cleaned, _ = scan(text)
    found = []
    for pattern in CREDIT:
        for match in pattern.finditer(cleaned):
            found.append(" ".join(cleaned[max(0, match.start() - 60):match.end() + 60].split()))
    return found


def problems(verbose: bool = False) -> list[str]:
    found: list[str] = []
    for relative, text in surfaces():
        cleaned, used = scan(text)
        if verbose and used:
            print(f"ok   {relative}: allowed {', '.join(used)}")
        for pattern in CREDIT:
            for match in pattern.finditer(cleaned):
                start = max(0, match.start() - 60)
                snippet = " ".join(cleaned[start:match.end() + 60].split())
                line = cleaned[:match.start()].count("\n") + 1
                found.append(f"{relative}:{line} reads as agent authorship: ...{snippet}...")
    return found


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="no agent or model name credits the work")
    parser.add_argument("--verbose", action="store_true")
    args = parser.parse_args(argv)

    found = problems(args.verbose)
    if found:
        for problem in found:
            print(f"FAIL {problem}", file=sys.stderr)
        print(f"\n{len(found)} user-facing sentence(s) credit an agent or a model. A page may "
              f"name the tool and the person; it may not name who or what produced the "
              f"verdict in place of them.", file=sys.stderr)
        return 1
    read = len(surfaces())
    print(f"ok  {read} user-facing surfaces read, no agent or model credited with the work")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
