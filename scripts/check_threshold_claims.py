"""Fails when a document or comment states a model threshold the model does not ship.

The engine's malicious and suspicious lines live in ``phishscope/weights.json`` and
move whenever the model is refit. Prose that quotes them does not move with them:
this page and several module comments said 46.5/36.5 for a day after the refit to
49.5/39.5, which is a number a reader would take as current and act on.

The check is deliberately narrow. It reads the two assertive shapes that appear in
this repository - ``malicious >= X`` / ``suspicious >= X`` and ``thresholds are X
for malicious`` - and compares X with the committed weights. Lines that are
explicitly about an earlier line (they say pre-refit, "then in force", "for a line
of", or name a historical run) are skipped, because those statements are true.

    python3 scripts/check_threshold_claims.py
"""

from __future__ import annotations

import glob
import json
import os
import re
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

HISTORICAL = ("pre-refit", "then in force", "before the refit", "earlier revision",
              "for a line of", "earlier version")

PATTERNS = [
    re.compile(r"malicious\s*>=\s*(\d+(?:\.\d+)?)"),
    re.compile(r"suspicious\s*>=\s*(\d+(?:\.\d+)?)"),
    re.compile(r"thresholds?\s+(?:are|is)\s*(\d+(?:\.\d+)?)\s+for\s+malicious"),
    # The two shapes the published page actually used, both of which slipped through: an arrow
    # from the model's boundary to the integer cutoff, and "the model's own boundary is X".
    re.compile(r"flag_threshold\s*(?:&middot;|·)\s*(\d+(?:\.\d+)?)\s*(?:&rarr;|→|->)"),
    re.compile(r"boundary\s+is\s*(\d+(?:\.\d+)?)"),
]

TARGETS = (
    ["README.md", "docs/METHOD.md", "docs/EXTERNAL.md"]
    # The published pages quote the thresholds too, and they were outside this check: index.html
    # stated the model's boundary and the integer cutoff a refit behind what the model ships. A
    # guard that reads the prose but not the page it publishes is reading the wrong half.
    + sorted(glob.glob(os.path.join(ROOT, "docs", "*.html")))
    + sorted(glob.glob(os.path.join(ROOT, "docs", "engine", "*.py")))
    + sorted(glob.glob(os.path.join(ROOT, "phishscope", "*.py")))
    + sorted(glob.glob(os.path.join(ROOT, "scripts", "*.py")))
)


def main() -> int:
    with open(os.path.join(ROOT, "phishscope", "weights.json"), encoding="utf-8") as fh:
        shipped = json.load(fh)["thresholds"]
    allowed = {float(shipped["malicious"]), float(shipped["suspicious"])}

    claims = 0
    bad: list[str] = []
    for path in TARGETS:
        rel = os.path.relpath(path, ROOT)
        with open(path, encoding="utf-8", errors="replace") as fh:
            for number, line in enumerate(fh, 1):
                if any(marker in line for marker in HISTORICAL):
                    continue
                for pattern in PATTERNS:
                    for match in pattern.finditer(line):
                        claims += 1
                        value = float(match.group(1))
                        if value not in allowed:
                            bad.append(f"{rel}:{number}: states {value}, "
                                       f"weights.json ships {sorted(allowed)}")

    print(f"threshold claims checked: {claims} in {len(TARGETS)} files")
    if bad:
        print("stale threshold claims:")
        for item in bad:
            print("  " + item)
        return 1
    print("every stated threshold matches phishscope/weights.json: %d claim(s) in %d file(s)"
          % (claims, len(TARGETS)))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
