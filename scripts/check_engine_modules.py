#!/usr/bin/env python3
"""Every module the browser engine imports must be in the list the page ships.

The console writes a fixed list of modules into the browser's filesystem and then imports
phishscope.analyzer inside Pyodide. When a new module joins the package and not the list, the
import raises ModuleNotFoundError, the engine sets "engine: failed to load", and the page still
renders - because the queue is precomputed. That is how it looked on 31 December 2026:
phishscope/params.py existed, docs/engine.js did not name it, and the live demo had no working
engine while every guard passed.

So: the list and the imports are compared. A module in the import closure that the list omits
fails, and a listed module with no file shipped fails too.

    python3 scripts/check_engine_modules.py
"""

from __future__ import annotations

import os
import re
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
ENGINE = os.path.join(ROOT, "docs", "engine.js")
PACKAGE = os.path.join(ROOT, "phishscope")
ROOTS = ("analyzer", "urls")
IMPORT = re.compile(r"^\s*from\s+\.(\w*)\s+import\s+([^\n(]+|\()", re.M)


def shipped() -> list[str]:
    text = open(ENGINE, encoding="utf-8").read()
    match = re.search(r"const MODULES = \[(.*?)\];", text, re.S)
    if not match:
        return []
    return re.findall(r'"([\w]+)"', match.group(1))


def closure() -> set[str]:
    """Every package module reachable from the engine's entry points."""
    seen: set[str] = set()
    queue = list(ROOTS)
    while queue:
        name = queue.pop()
        if name in seen:
            continue
        path = os.path.join(PACKAGE, name + ".py")
        if not os.path.exists(path):
            continue
        seen.add(name)
        source = open(path, encoding="utf-8").read()
        for base, names in IMPORT.findall(source):
            if base:
                queue.append(base)
                continue
            for part in re.split(r"[,\s]+", names.replace("(", " ")):
                part = part.strip().strip("()")
                if part and part.isidentifier():
                    queue.append(part)
    seen.add("__init__")
    return seen


def main() -> int:
    listed = shipped()
    if not listed:
        print("FAIL docs/engine.js carries no MODULES list; the page would ship no engine")
        return 1
    needed = closure()
    missing = sorted(needed - set(listed))
    absent = sorted(name for name in listed
                    if not os.path.exists(os.path.join(ROOT, "docs", "engine", name + ".py")))
    problems = []
    if missing:
        problems.append("the engine imports %s and docs/engine.js does not list %s: the browser "
                        "boot fails with ModuleNotFoundError and the page still renders"
                        % (", ".join(sorted(needed)), ", ".join(missing)))
    if absent:
        problems.append("docs/engine.js lists %s and docs/engine/ carries no such file"
                        % ", ".join(absent))
    if problems:
        for problem in problems:
            print("FAIL " + problem)
        return 1
    print("engine modules: %d listed, %d imported, every import shipped" % (len(listed), len(needed)))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
