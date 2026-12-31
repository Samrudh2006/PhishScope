#!/usr/bin/env python3
"""Every element the console's scripts reach for has to exist on the page.

The console is the demo, and its scripts find their elements by id. A renamed id does not fail
anything: `getElementById` returns null, the handler that needed it silently does nothing, and the
page still renders - the queue is precomputed, so the screen looks alive while a control has
stopped working. That is the same shape as the engine that failed to load this morning, one layer
up: the page is fine and the thing behind it is dead.

So this reads every id the three console scripts ask for and requires it in docs/console.html,
unless the script creates that element itself.

    python3 scripts/check_console_dom.py
"""

from __future__ import annotations

import os
import re
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PAGE = os.path.join(ROOT, "docs", "console.html")
SCRIPTS = ("app.js", "engine.js", "replay.js")
BY_ID = re.compile(r"""getElementById\(\s*["']([^"']+)["']\s*\)""")
BY_SELECTOR = re.compile(r"""querySelector(?:All)?\(\s*["']#([\w-]+)["']\s*\)""")
CREATED = re.compile(r"""setAttribute\(\s*["']id["']\s*,\s*["']([^"']+)["']|\.id\s*=\s*["']([^"']+)["']""")


def main() -> int:
    page = open(PAGE, encoding="utf-8").read()
    present = set(re.findall(r'id="([^"]+)"', page))
    wanted: dict[str, str] = {}
    created: set[str] = set()
    for name in SCRIPTS:
        path = os.path.join(ROOT, "docs", name)
        if not os.path.exists(path):
            print("FAIL docs/%s is missing: the console cannot work without it" % name)
            return 1
        source = open(path, encoding="utf-8").read()
        for match in BY_ID.finditer(source):
            wanted.setdefault(match.group(1), name)
        for match in BY_SELECTOR.finditer(source):
            wanted.setdefault(match.group(1), name)
        for match in CREATED.finditer(source):
            created.add(match.group(1) or match.group(2))
    if not wanted:
        print("FAIL no element id is referenced by the console's scripts: this check examined "
              "nothing, so a pass would describe the pattern rather than the page")
        return 1
    missing = sorted(name for name in wanted if name not in present and name not in created)
    if missing:
        for name in missing:
            print("FAIL docs/%s asks for #%s, which docs/console.html does not have and no script "
                  "creates: that control would do nothing when clicked" % (wanted[name], name))
        return 1
    print("console dom: %d element id(s) referenced by three scripts, every one on the page or "
          "created by the script that wants it" % len(wanted))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
