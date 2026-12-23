"""The per-flag page has to be the one the committed rows produce.

The page is where a reviewer checks which URL flag costs false positives. A
stale page would name the wrong flag, and the generator refuses to label rows it
cannot match to the summary, so a reordered rows file fails loudly.
"""
from __future__ import annotations

import os
import subprocess
import sys
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


class FlagFalsePositiveTests(unittest.TestCase):
    def test_the_committed_page_matches_the_rows(self):
        run = subprocess.run([sys.executable, "scripts/build_flag_fps.py", "--check"],
                             cwd=ROOT, capture_output=True, text=True)
        self.assertEqual(run.returncode, 0, run.stdout + run.stderr)

    def test_the_page_names_the_flags_that_cost_headroom(self):
        with open(os.path.join(ROOT, "docs", "FALSE-POSITIVES.md"), encoding="utf-8") as fh:
            page = fh.read()
        self.assertIn("## The flags that cost benign headroom", page)
        self.assertIn("moderate_tld", page)


if __name__ == "__main__":
    unittest.main()
