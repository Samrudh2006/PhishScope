import json
import os
import subprocess
import sys
import tempfile
import unittest


class PageNumberTests(unittest.TestCase):
    def setUp(self):
        self.root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        self.page_path = os.path.join(self.root, "docs", "index.html")
        self.page = open(self.page_path, encoding="utf-8").read()
        self.collected = json.load(open(os.path.join(self.root, "eval", "results", "test_count.json"),
                                       encoding="utf-8"))["count"]

    def guard(self, page=None):
        cmd = [sys.executable, os.path.join(self.root, "scripts", "check_page.py")]
        if page:
            cmd += ["--page", page]
        return subprocess.run(cmd, cwd=self.root, capture_output=True, text=True)

    def broken_page(self, broken):
        """Run the guard against a copy of the page, so a real page is never edited."""
        self.assertNotEqual(broken, self.page, "the break changed nothing: the check is untested")
        handle = tempfile.NamedTemporaryFile("w", suffix=".html", delete=False, encoding="utf-8")
        with handle:
            handle.write(broken)
        try:
            return self.guard(handle.name)
        finally:
            os.unlink(handle.name)

    def test_the_page_numbers_match_the_committed_metrics(self):
        result = self.guard()
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)

    def test_the_guard_fails_when_the_page_states_a_stale_test_count(self):
        result = self.broken_page(
            self.page.replace(f"{self.collected} tests", f"{self.collected - 1} tests"))
        self.assertNotEqual(result.returncode, 0, "a page with the wrong test count passed")
        self.assertIn("tests", result.stdout)

    def test_the_guard_fails_when_only_the_stat_strip_is_stale(self):
        """The prose keeps the right count, so only the strip is wrong."""
        # The label carries the environment the count belongs to; only the number moves here,
        # so the guard has to catch a wrong number under a correct label.
        label = "tests, collected by the build in the full-dependency environment"
        marker = f"<b>{self.collected}</b><span>{label}</span>"
        self.assertIn(marker, self.page)
        result = self.broken_page(
            self.page.replace(marker, f"<b>{self.collected - 1}</b><span>{label}</span>"))
        self.assertNotEqual(result.returncode, 0, "a stale stat strip passed")
        self.assertIn("strip", result.stdout)

    def test_the_guard_fails_when_one_rows_figure_moves(self):
        """Only the test_pooled row changes; the same value still sits elsewhere."""
        metrics = json.load(open(os.path.join(self.root, "eval", "results", "metrics.json"),
                                encoding="utf-8"))
        value = f"{metrics['test_pooled']['precision']:.3f}"
        start = self.page.index('<td data-label="split">test_pooled</td>')
        end = self.page.index("</tr>", start)
        at = self.page.index(value, start)
        self.assertLess(at, end, "test_pooled's row does not carry its precision")
        wrong = "0.900" if value != "0.900" else "0.901"
        broken = self.page[:at] + wrong + self.page[at + len(value):]
        result = self.broken_page(broken)
        self.assertNotEqual(result.returncode, 0, "a wrong precision in its own row passed")
        self.assertIn("test_pooled", result.stdout)


if __name__ == "__main__":
    unittest.main()
