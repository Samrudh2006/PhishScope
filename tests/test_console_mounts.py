"""The console mounts exactly what its engine can reach, and the verdict does not move.

The list in docs/engine.js is what gets written into the browser's filesystem, so it decides what
the console carries on every visit. Two failure modes matter and they point in opposite
directions:

  * a module in the import closure that the list omits - the import raises ModuleNotFoundError
    inside Pyodide, the engine reports "failed to load", and the page still renders because the
    queue is precomputed. That happened on 31 December with params.py.
  * a module in the list that the closure never reaches - dead weight fetched and written on every
    visit. report and redact were exactly that, and they were removed on 2 January.

The second one is where a careless cut does damage, so the closure is computed the way Python
resolves it, including imports inside functions: auth.py imports dnsq from inside the SPF/DKIM
path, and dnsq looks unused to anyone grepping module-level imports. It is mounted, and it has to
stay mounted.

The verdict test is the other half: cutting what the page mounts must not change what the tool
says. The bundled sample's full verdict is pinned, so any change to the engine that alters it is
red here rather than discovered later.
"""

from __future__ import annotations

import hashlib
import json
import os
import sys
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "scripts"))

import check_engine_modules as guard  # noqa: E402
from phishscope import analyzer  # noqa: E402

SAMPLE = os.path.join(ROOT, "docs", "samples", "huntington-bank-phish.eml")
VERDICT_SHA256 = "c47d539057149ba6bd2ea9a8adb9d0a1f05a8d285d5cd93b247bf675bcddbf47"


class ConsoleMounts(unittest.TestCase):
    def test_the_mounted_list_is_exactly_the_import_closure(self):
        shipped = set(guard.shipped())
        closure = guard.closure()
        self.assertTrue(shipped, "the mount list could not be read, so this test proves nothing")
        self.assertEqual(sorted(shipped - closure), [],
                         "these modules are written into the browser and never imported by the "
                         "engine: they are fetched on every visit for nothing")
        self.assertEqual(sorted(closure - shipped), [],
                         "these modules are imported by the engine and never written into the "
                         "browser: the console would fail to load for a visitor")

    def test_the_sample_verdict_is_unchanged(self):
        raw = open(SAMPLE, "rb").read()
        verdict = analyzer.analyze_bytes(raw).to_dict()
        # Everything the verdict says, minus how long it took to say it: elapsed_ms is the only
        # field that moves between two runs on the same bytes, and pinning it would make this test
        # red for a reason that has nothing to do with what it is protecting.
        verdict.pop("elapsed_ms", None)
        payload = json.dumps(verdict, sort_keys=True, default=str)
        self.assertEqual(hashlib.sha256(payload.encode()).hexdigest(), VERDICT_SHA256,
                         "the console's verdict on the bundled sample changed; what the page "
                         "mounts must not change what the tool says")


if __name__ == "__main__":
    unittest.main()
