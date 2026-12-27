"""The matrix is generated, checked, and cannot outlive the code it describes."""
import json
import os
import subprocess
import sys
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "scripts"))

import build_attack_matrix as matrix  # noqa: E402


class AttackMatrixTests(unittest.TestCase):
    def setUp(self):
        self.mapping = matrix.load(matrix.MAPPING)

    def test_the_committed_page_is_what_the_generator_writes(self):
        run = subprocess.run([sys.executable, os.path.join(ROOT, "scripts", "build_attack_matrix.py"),
                              "--check"], capture_output=True, text=True)
        self.assertEqual(run.returncode, 0, run.stderr)

    def test_every_covered_row_cites_a_function_that_exists(self):
        for row in self.mapping["rows"]:
            if row["claim"] == "none":
                continue
            self.assertIsNone(matrix.cited_function_exists(row["evidence"]),
                              "%s cites %s" % (row["technique"], row["evidence"]))

    def test_a_gap_must_say_what_it_would_take(self):
        for row in self.mapping["rows"]:
            if row["claim"] == "none":
                self.assertTrue(row["detail"].strip(), row["technique"])
                self.assertIsNone(row["signal"], row["technique"])

    def test_the_validator_rejects_a_citation_whose_function_is_gone(self):
        broken = json.loads(json.dumps(self.mapping))
        broken["rows"][1]["evidence"] = "urls.analyze_nothing"
        self.assertTrue(any("analyze_nothing" in p for p in matrix.validate(broken)))

    def test_the_page_prints_the_gaps_and_the_measured_column(self):
        with open(matrix.OUT, encoding="utf-8") as handle:
            page = handle.read()
        self.assertIn("## Not covered:", page)
        # The measured column is read from the committed results, not typed here: a
        # figure copied into a test goes stale exactly when the artefact it describes
        # changes, and then the test either fails for the wrong reason or is quietly
        # edited to match.
        with open(os.path.join(matrix.ROOT, "eval", "results", "metrics.json"), encoding="utf-8") as handle:
            pooled = json.load(handle)["test_pooled"]
        self.assertIn("precision %.3f" % pooled["precision"], page)
        self.assertIn("recall %.3f" % pooled["recall"], page)
        # A row with no committed measurement prints "-" rather than an estimate.
        self.assertIn("| T1566.001 | Spearphishing Attachment", page)


if __name__ == "__main__":
    unittest.main()
