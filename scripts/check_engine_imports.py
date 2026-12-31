#!/usr/bin/env python3
"""The browser's copy of the package has to import and analyse, not just exist.

check_engine_copy compares the shipped files with the package and check_engine_modules compares
the page's module list with the imports; both are static. Neither would have noticed that
`docs/engine/` imported cleanly only because the repository's own `phishscope/` package was
also on the path - the browser has no such fallback.

So this builds the browser's world: it copies the shipped modules into a temporary directory as
a package and imports them in a subprocess with only that directory on the path, then analyses a
message with the result. A module that is imported but not shipped, a name that only resolves
against the full package, and a syntax error all fail here, in a second, without a browser.

    python3 scripts/check_engine_imports.py
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SHIPPED = os.path.join(ROOT, "docs", "engine")
SAMPLE = os.path.join(ROOT, "docs", "samples", "huntington-bank-phish.eml")

PROBE = r"""
import json, sys
from phishscope.analyzer import analyze_bytes, __version__
with open(sys.argv[1], "rb") as fh:
    result = analyze_bytes(fh.read(), source="probe").to_dict()
print(json.dumps({"version": __version__, "verdict": result["verdict"], "score": result["score"]}))
"""


def main() -> int:
    if not os.path.isdir(SHIPPED):
        print("FAIL docs/engine/ is missing: the console has nothing to load")
        return 1
    work = tempfile.mkdtemp(prefix="engine-import-")
    try:
        package = os.path.join(work, "phishscope")
        os.makedirs(package)
        copied = 0
        for name in sorted(os.listdir(SHIPPED)):
            if name.endswith(".py") or name.endswith(".json"):
                shutil.copy(os.path.join(SHIPPED, name), os.path.join(package, name))
                copied += name.endswith(".py")
        environment = dict(os.environ)
        # Only the shipped copy: the repository root is deliberately not on the path, because the
        # browser does not have it. Anything that resolves from the full package would hide here.
        environment["PYTHONPATH"] = work
        run = subprocess.run([sys.executable, "-c", PROBE, SAMPLE], cwd=work, env=environment,
                             capture_output=True, text=True)
        if run.returncode != 0:
            tail = [line for line in (run.stderr or "").strip().splitlines() if line.strip()]
            print("FAIL the shipped engine does not import or analyse on its own:")
            for line in tail[-4:]:
                print("  " + line)
            return 1
        result = json.loads(run.stdout.strip().splitlines()[-1])
        print("engine imports: %d module(s) shipped, analysed the sample as %s %d on engine %s"
              % (copied, result["verdict"], result["score"], result["version"]))
        return 0
    finally:
        shutil.rmtree(work, ignore_errors=True)


if __name__ == "__main__":
    raise SystemExit(main())
