"""The landing path repairs a stale index entry before it refuses the tree.

The condition is this environment's, not a hypothetical: core.checkStat=false, and a file
rewritten to the same size in the same second, so `git add` leaves the previous blob in the index
while the bytes on disk have changed. check_staged then refuses a tree that was staged a moment
earlier, and it refuses the same way on every retry - which is how a lane learns to route around
its own gate instead of through it.

So the test builds that exact state in a throwaway repository and requires repair_index to clear
it. What it does not cover: it does not run land.py end to end (that would commit), and it does
not reproduce the sandbox's stat behaviour, it forces the stale entry directly, because the entry
is the condition the repair works on.
"""

from __future__ import annotations

import os
import shutil
import subprocess
import sys
import tempfile
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "scripts"))

import land  # noqa: E402


class RepairIndex(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.git("init", "-q")
        self.git("config", "user.name", "Venkata Satya Samrudh Dwivedula")
        self.git("config", "user.email", "samrudhdwivedula12@gmail.com")
        self.git("config", "core.checkStat", "false")
        os.makedirs(os.path.join(self.tmp, "docs"))
        self.path = os.path.join(self.tmp, "docs", "build.json")
        self.write('{"a": 1}')
        self.git("add", "docs/build.json")
        self.git("commit", "-q", "-m", "first")
        self.original_root = land.ROOT
        land.ROOT = self.tmp

    def tearDown(self):
        land.ROOT = self.original_root
        shutil.rmtree(self.tmp, ignore_errors=True)

    def git(self, *args):
        return subprocess.run(["git"] + list(args), cwd=self.tmp, capture_output=True, text=True,
                              check=False)

    def write(self, text):
        with open(self.path, "w", encoding="utf-8") as fh:
            fh.write(text)

    def test_the_stale_entry_is_repaired_before_the_check(self):
        head_blob = self.git("rev-parse", "HEAD:docs/build.json").stdout.strip()
        self.write('{"a": 2}')  # same size, different bytes
        self.git("add", "docs/build.json")
        # The condition: the index keeps the blob from before the rewrite.
        self.git("update-index", "--cacheinfo", "100644,%s,docs/build.json" % head_blob)
        self.assertEqual([gap[0] for gap in land.index_gaps()], ["docs/build.json"],
                         "the fixture did not produce a stale index entry, so the repair below "
                         "would pass without proving anything")
        self.assertGreater(land.repair_index(), 0)
        self.assertEqual(land.index_gaps(), [])
        staged = self.git("ls-files", "-s", "--", "docs/build.json").stdout.split()[1]
        on_disk = self.git("hash-object", "--", "docs/build.json").stdout.strip()
        self.assertEqual(staged, on_disk)


if __name__ == "__main__":
    unittest.main()
