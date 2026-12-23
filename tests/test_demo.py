"""`phishscope demo` must work with nothing supplied, from an installed wheel."""
import io
import os
import tempfile
import unittest
from contextlib import redirect_stdout

from phishscope import cli


class DemoTests(unittest.TestCase):
    def test_the_message_ships_inside_the_package(self):
        path = cli.demo_sample()
        self.assertTrue(os.path.exists(path), path)
        self.assertIn(os.sep + "phishscope" + os.sep, path)

    def test_demo_triages_and_explains(self):
        buffer = io.StringIO()
        with redirect_stdout(buffer):
            code = cli.main(["demo"])
        self.assertEqual(code, 0)
        text = buffer.getvalue()
        self.assertIn("MALICIOUS", text)
        self.assertIn("Verdict malicious", text)
        # The explanation has to be the one built from this analysis, including the
        # signals that argued the other way - that block is the whole point.
        self.assertIn("What argued the other way", text)
        self.assertIn("What would make this benign", text)

    def test_demo_json_format_still_prints_the_explanation(self):
        buffer = io.StringIO()
        with redirect_stdout(buffer):
            code = cli.main(["demo", "--format", "json"])
        self.assertEqual(code, 0)
        text = buffer.getvalue()
        self.assertIn('"verdict"', text)
        self.assertIn("What to do next", text)


if __name__ == "__main__":
    unittest.main()
