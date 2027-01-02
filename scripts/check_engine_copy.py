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
    # A copy the page does not mount is invisible: check_engine_copy read the mount list and
    # ignored everything else in the directory, so on 2 January two files were deleted from here
    # while another project imported them, and nothing in this repository went red. The directory
    # is the console's payload, not a library, and it now has to say so exactly.
    for directory in copy_dirs:
        rel = os.path.relpath(directory, ROOT)
        present = sorted(f[: -len(".py")] for f in os.listdir(directory) if f.endswith(".py"))
        for orphan in present:
            if orphan not in names:
                problems.append(
                    f"{rel}/{orphan}.py is not in the page's module list: a copy nothing loads "
                    f"drifts unwatched, and anything importing it is importing a file this "
                    f"console does not carry"
                )

    # The same class of silent break, one step in: a mounted module that imports something the
    # page does not mount. It would fail only in the browser, on the code path that reaches the
    # import, and only for a visitor. auth.py imports dnsq from inside a function, which is why
    # the mount list cannot be derived from a module-level grep of the imports.
    import_re = re.compile(r"^\s*from\s+(?:\.|phishscope\.)(\w*)\s+import", re.M)
    for directory in copy_dirs:
        rel = os.path.relpath(directory, ROOT)
        for name in names:
            path = os.path.join(directory, f"{name}.py")
            if not os.path.exists(path):
                continue
            with open(path, encoding="utf-8") as fh:
                source = fh.read()
            for target in import_re.findall(source):
                target = target or name
                if target and target not in names:
                    problems.append(
                        f"{rel}/{name}.py imports .{target}, which the page does not mount: it "
                        f"would fail in the browser on the path that reaches it"
                    )

    if problems:
        for problem in problems:
            print(f"FAIL {problem}")
        print(f"{len(problems)} of {len(names)} browser modules are not the package's copy")
        return 1
    print(f"ok {checked} browser modules are byte-identical to phishscope/")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
