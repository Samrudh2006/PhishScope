#!/usr/bin/env python3
"""The hero card must match a fresh analysis: a scan shown on the page is a measurement.

    python3 scripts/check_hero.py

Regenerating is `python3 scripts/build_hero.py --write`. This exists as its own guard so the
page cannot drift from the engine: the card carries a score, a verdict and three contributions,
and every one of them is recomputable from the committed fixture.
"""

import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import build_hero  # noqa: E402


def main() -> int:
    return build_hero.main([])


if __name__ == "__main__":
    raise SystemExit(main())
