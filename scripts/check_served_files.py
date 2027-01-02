"""Every file the page fetches at runtime is actually served.

The build record proves a file exists in the tree, the reader check proves the page renders, and
neither can prove the server hands the file over. A hosting rule - GitHub Pages' Jekyll build
skips any path with a segment starting with an underscore, for one - can 404 a committed file
while every check on the tree passes, and the page then looks half-working rather than dead.

So this asks the deployed site for each path the page fetches at runtime and requires 200. The
paths are read from the page's own sources, not listed here, so a new fetch is covered the moment
it lands.

    python3 scripts/check_served_files.py

Exit 0 when every path answers 200, 1 when one does not, 3 when the site cannot be reached at all
- a check that could not ask the server has not learned anything about it.
"""

from __future__ import annotations

import os
import re
import sys
import urllib.error
import urllib.request

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
BASE = "https://samrudh2006.github.io/PhishScope/"
SOURCES = ("docs/index.html", "docs/app.js", "docs/engine.js")


def runtime_paths() -> list[str]:
    """Relative paths the page fetches, plus the engine modules it loads into Pyodide."""
    found = set()
    for name in SOURCES:
        path = os.path.join(ROOT, name)
        if not os.path.exists(path):
            continue
        text = open(path, encoding="utf-8").read()
        for match in re.finditer(r"""fetch\(\s*['"]([^'"]+)['"]""", text):
            found.add(match.group(1))
        for match in re.finditer(r"""["'](\./)?(data/[\w./-]+\.(?:json|jsonl))["']""", text):
            found.add(match.group(2))
        modules = re.search(r"MODULES\s*=\s*\[([^\]]*)\]", text)
        if modules:
            for module in re.findall(r"""["']([\w.-]+)["']""", modules.group(1)):
                found.add("engine/%s.py" % module)
            found.add("engine/weights.json")
    cleaned = sorted({p.lstrip("./") for p in found if not p.startswith("http")})
    return cleaned


def main() -> int:
    paths = runtime_paths()
    if not paths:
        print("check_served_files: the page fetches nothing at runtime, which cannot be right - "
              "this check reads fetch() calls and the engine module list. Exit 3, not a pass.",
              file=sys.stderr)
        return 3
    problems = []
    checked = 0
    for path in paths:
        url = BASE + path
        request = urllib.request.Request(url, method="GET",
                                         headers={"Cache-Control": "no-cache"})
        try:
            with urllib.request.urlopen(request, timeout=20) as response:
                status = response.status
        except urllib.error.HTTPError as exc:
            status = exc.code
        except (urllib.error.URLError, OSError) as exc:
            print("check_served_files: the site could not be reached (%s), so whether %d runtime "
                  "path(s) are served is unverified. Exit 3, not a pass." % (exc, len(paths)),
                  file=sys.stderr)
            return 3
        checked += 1
        if status != 200:
            problems.append("%s answered %d" % (path, status))
    if problems:
        for problem in problems:
            print("FAIL the page fetches a file the server does not serve: " + problem,
                  file=sys.stderr)
        print("     a committed file that 404s is a hosting rule, not a tree defect: GitHub Pages "
              "skips paths whose segments start with an underscore unless .nojekyll is present",
              file=sys.stderr)
        return 1
    # The scope is in the sentence, not only in the name: this asks whether the paths a page
    # fetches are served, and a page the site has never deployed still answers 200 for all of
    # them. A reader must not take this green for "the deploy is current" - check_live answers
    # that question, and it compares the served page with this commit.
    print("check_served_files: %d runtime path(s) fetched from %s, every one answered 200; this "
          "does not check whether the deploy is current, only that these paths are served"
          % (checked, BASE))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
