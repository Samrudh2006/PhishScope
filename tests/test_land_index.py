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
        # No core.checkStat here: the values git accepts are default and minimal, so "false" is a
        # fatal config error on a newer git and it broke every git call in this fixture on the
        # runner. The fixture builds the stale entry itself now, so it does not need the setting.
        os.makedirs(os.path.join(self.tmp, "docs"))
        self.path = os.path.join(self.tmp, "docs", "build.json")
        self.write('{"a": 1}')
        self.git("add", "docs/build.json")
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
        # No commit, no rev-parse, no HEAD: the fixture writes both blobs itself, so nothing here
        # depends on git's identity configuration or on a commit succeeding on a runner.
        old_blob = self.git("hash-object", "-w", "--", "docs/build.json").stdout.strip()
        self.assertTrue(old_blob, "could not write the old blob: %s"
                        % (self.git("hash-object", "-w", "--", "docs/build.json").stderr or "").strip())
        head_blob = old_blob
        self.write('{"a": 2}')  # same size, different bytes
        # Build the stale entry directly and read it back, rather than relying on a side effect of
        # `git add`: how the local git decides to cache a same-size rewrite is exactly what differs
        # between this box and the runner, and a fixture that depends on it proves nothing where it
        # is most needed.
        forced = self.git("update-index", "--add", "--cacheinfo",
                          "100644,%s,docs/build.json" % head_blob)
        self.assertEqual(forced.returncode, 0, "could not build the stale entry: %s"
                         % (forced.stderr or forced.stdout).strip())
        staged = self.git("ls-files", "-s", "--", "docs/build.json").stdout.split()[1]
        on_disk = self.git("hash-object", "--", "docs/build.json").stdout.strip()
        self.assertEqual(staged, head_blob, "the index does not hold the old blob, so the "
                                           "condition under test was never built")
        self.assertNotEqual(on_disk, head_blob, "the working tree still holds the old bytes, so "
                                                "there is nothing to repair")
        self.assertEqual([gap[0] for gap in land.index_gaps()], ["docs/build.json"],
                         "the fixture built a stale entry and index_gaps did not see it")
        self.assertGreater(land.repair_index(), 0)
        self.assertEqual(land.index_gaps(), [])
        staged = self.git("ls-files", "-s", "--", "docs/build.json").stdout.split()[1]
        on_disk = self.git("hash-object", "--", "docs/build.json").stdout.strip()
        self.assertEqual(staged, on_disk)


if __name__ == "__main__":
    unittest.main()
