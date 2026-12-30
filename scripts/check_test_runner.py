#!/usr/bin/env python3
"""The guards must run the test runner CI runs, and the count must be visible.

unittest and pytest do not collect the same tests. Most of the suite's files are
plain functions rather than TestCase classes, so unittest discovers a fraction of
what pytest collects: on the day this was written, 51 of 482. The ratio moves as
the suite grows, so it is not quoted here as a fixed number - the guard prints the
counts it measured on every run. A "guards green" claim from a unittest run would
have covered about a tenth of the suite, and its output ("51 tests") would have
looked like a pass.

So: check_all must invoke pytest, and pytest must collect at least as many tests
as unittest does. Both counts are printed either way.

    python3 scripts/check_test_runner.py
"""

from __future__ import annotations

import os
import re
import subprocess
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def _count(args: list[str], pattern: str) -> tuple[int, str]:
    run = subprocess.run([sys.executable, "-m"] + args, cwd=ROOT, capture_output=True, text=True)
    match = re.search(pattern, (run.stdout or "") + (run.stderr or ""))
    return (int(match.group(1)) if match else 0), (run.stderr or run.stdout)


def main() -> int:
    problems: list[str] = []
    pytest_run = subprocess.run([sys.executable, "-m", "pytest", "--version"],
                                cwd=ROOT, capture_output=True, text=True)
    if pytest_run.returncode != 0:
        print("FAIL pytest is not installed: check_all cannot run the suite CI runs", file=sys.stderr)
        return 1
    pytest_count, _ = _count(["pytest", "--collect-only", "-p", "no:cacheprovider"],
                             r"(\d+) tests? collected")
    unittest_count, output = _count(["unittest", "discover", "-s", "tests", "-q"], r"Ran (\d+) test")
    if pytest_count == 0:
        problems.append("pytest collected no tests")
    if unittest_count > pytest_count:
        problems.append("unittest discovers %d tests, pytest collects %d: the runners disagree and "
                        "CI's runner is the one to trust" % (unittest_count, pytest_count))
    with open(os.path.join(ROOT, "scripts", "check_all.py"), encoding="utf-8") as fh:
        runner = fh.read()
    if '"-m", "pytest"' not in runner:
        problems.append("scripts/check_all.py does not run pytest, so its green is not CI's green")
    # A presence check cannot tell the suite run from a --version probe or a collect-only pass:
    # the file holds three pytest invocations and any one of them keeps the string present. The
    # line that runs the suite is the one with the cache plugin off, and that is the one to name.
    # The collect-only pass turns the cache plugin off too, so the suite run is the line that has
    # both the plugin flag and -q: one line, and the one a green claim comes from.
    suite = [line for line in runner.splitlines()
             if '"no:cacheprovider"' in line and '"-q"' in line]
    if len(suite) != 1:
        problems.append("scripts/check_all.py has %d suite invocations, expected exactly one"
                        % len(suite))
    elif '"pytest"' not in suite[0]:
        problems.append("the suite invocation in scripts/check_all.py does not name pytest: %s"
                        % suite[0].strip())
    if "tests (pytest)" not in runner:
        problems.append("scripts/check_all.py does not print the runner name beside the count")
    if problems:
        for problem in problems:
            print("FAIL " + problem, file=sys.stderr)
        return 1
    print("ok  pytest collects %d tests, unittest discovers %d, check_all runs pytest"
          % (pytest_count, unittest_count))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
