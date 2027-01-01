#!/usr/bin/env python3
"""The console's runtime preloads must point at the runtime the console actually loads.

docs/console.html starts the Pyodide fetches with the document instead of a second later, which is
worth about a second of the cold start. Those hints name a CDN URL with a version in it, and
./engine.js names the same runtime in its CDN constant. When pyodide is upgraded in one place and
not the other the page silently preloads a file nothing uses: the console still works, the number
gets worse, and nothing says so. This is the check that says so.

    python3 scripts/check_console_preload.py
"""

from __future__ import annotations

import os
import re
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PAGE = os.path.join(ROOT, "docs", "console.html")
ENGINE = os.path.join(ROOT, "docs", "engine.js")


def main() -> int:
    page = open(PAGE, encoding="utf-8").read()
    engine = open(ENGINE, encoding="utf-8").read()

    cdn = re.search(r'const\s+CDN\s*=\s*"([^"]+)"', engine)
    if not cdn:
        print("engine.js has no CDN constant: nothing to compare the preloads against")
        return 1
    base = cdn.group(1)

    # The preloads are created by an inline script now, and only on the one-click path, so the
    # check reads the URLs out of the page text rather than out of markup.
    preloads = re.findall(r'"(https://cdn\.jsdelivr\.net/pyodide/[^"]+)"', page)
    if not preloads:
        print("console.html names no runtime URL: the one-click path pays for the cold start")
        return 1
    if 'has("run")' not in page:
        print("PROBLEM the runtime preloads are unconditional: a reader who came for the queue "
              "pays 5.4 MB for a page whose verdicts are precomputed")
        return 1
    wrong = [url for url in preloads if not url.startswith(base)]
    for url in wrong:
        print("PROBLEM preload %s does not sit under the engine's CDN %s" % (url, base))
    if wrong:
        return 1
    if 'rel="preconnect"' not in page:
        print("PROBLEM no preconnect: the TLS handshake to the CDN is paid inside the first fetch")
        return 1
    print("ok  %d runtime URL(s) under %s, preloaded only on the one-click path, with a preconnect"
          % (len(preloads), base))
    return 0


if __name__ == "__main__":
    sys.exit(main())
