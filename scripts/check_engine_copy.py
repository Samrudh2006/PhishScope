#!/usr/bin/env python3
"""The browser console runs a copy of the engine, and the copy has to be current.

`docs/engine/*.py` is what the console loads into Pyodide, and it is a copy of
the package rather than an import of it, because GitHub Pages serves files and
not an installed module. Nothing made the copy follow the package, so a fix could
land in `phishscope/` and leave the page running last week's engine - the exact
drift this repository has already caught twice in its pages, a number fixed in
one place and left in its twin.

The list of modules is read from `docs/engine.js` rather than from the directory,
so the guard checks what the page actually loads: a module added to the package
and to the loader but not to `docs/engine/` fails here, and so does an edit that
lands on one side only.

    python3 scripts/check_engine_copy.py
"""

from __future__ import annotations

import os
import re
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
ENGINE_JS = os.path.join(ROOT, "docs", "engine.js")
COPY_DIR = os.path.join(ROOT, "docs", "engine")
PACKAGE_DIR = os.path.join(ROOT, "phishscope")


def modules() -> list[str]:
    with open(ENGINE_JS, encoding="utf-8") as fh:
        source = fh.read()
    start = source.index("const MODULES = [")
    block = source[start:source.index("];", start)]
    return re.findall(r'"([a-z_]+)"', block)


def main() -> int:
    names = modules()
    if not names:
        print("FAIL no MODULES list found in docs/engine.js")
        return 1
    problems = []
    checked = 0
    # Two copies of the engine are committed: the one the console loads
    # (docs/engine/) and the one scripts/build_site.py writes (web/static/engine/).
    # The second is not loaded by a page, which is exactly why it drifted: it was
    # three modules behind (campaign, dom, redact) and could not import. Both are
    # held to the package here.
    copy_dirs = [COPY_DIR]
    site_copy = os.path.join(ROOT, "web", "static", "engine")
    if os.path.isdir(site_copy):
        copy_dirs.append(site_copy)
    for name in names:
        for directory in copy_dirs:
            shipped = os.path.join(directory, f"{name}.py")
            rel = os.path.relpath(directory, ROOT)
            package = os.path.join(PACKAGE_DIR, f"{name}.py")
            if not os.path.exists(shipped):
                problems.append(f"{name}.py is in the page's module list and not in {rel}/")
                continue
            if not os.path.exists(package):
                problems.append(f"{name}.py is in the page's module list and not in phishscope/")
                continue
            checked += 1
            with open(shipped, "rb") as fh:
                left = fh.read()
            with open(package, "rb") as fh:
                right = fh.read()
            if left != right:
                problems.append(
                    f"{name}.py differs: {rel}/ is {len(left)} bytes, phishscope/ is {len(right)}"
                )
        shipped = os.path.join(COPY_DIR, f"{name}.py")
    if problems:
        for problem in problems:
            print(f"FAIL {problem}")
        print(f"{len(problems)} of {len(names)} browser modules are not the package's copy")
        return 1
    print(f"ok {checked} browser modules are byte-identical to phishscope/")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
