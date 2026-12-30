#!/usr/bin/env python3
"""One command that runs every guard this repository actually has.

Enumerated, not listed: any scripts/check_*.py is run, any scripts/render_*.py
that knows a --check mode is run in it, and the test suite is run. A guard added
tomorrow is picked up without touching this file.

    python3 scripts/check_all.py            # run everything, exit non-zero on drift
    python3 scripts/check_all.py --self-test  # prove each guard fails on a broken number

The self-test matters more than the run: a guard that cannot fail is a script
that prints OK. It copies the page, breaks a number in the copy, and requires the
guard to reject it.
"""

from __future__ import annotations

import argparse
import glob
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
CONFIG = os.path.join(ROOT, "scripts", "check_all.json")
def _guard_dirs(root: str) -> list:
    return [d for d in ("scripts", "bench") if os.path.isdir(os.path.join(root, d))]


def _python_files(pattern: str, root: str | None = None) -> list:
    """Files matching a pattern, in this checkout unless a root is named.

    The root is a parameter because scripts/check_ci_parity.py has to be shown failing against a
    repository that is not this one. It defaults to ROOT everywhere else, so a caller that does
    not care cannot be given the wrong answer by forgetting to pass it.
    """
    base = root or ROOT
    found = []
    for folder in _guard_dirs(base):
        found += glob.glob(os.path.join(base, folder, pattern))
    return sorted(found)


def _run(path: str, *extra: str) -> subprocess.CompletedProcess:
    return subprocess.run([sys.executable, path] + list(extra), cwd=ROOT,
                          capture_output=True, text=True)


def _supports(path: str, flag: str) -> bool:
    try:
        with open(path, encoding="utf-8") as fh:
            return flag in fh.read()
    except OSError:
        return False


def guards(root: str | None = None) -> list:
    """Every check script, plus every renderer and builder that can verify without writing.

    The builders are here because CI runs four of them with --check and the runner used to
    enumerate none: build_sbom was the one nothing local ever ran, so a green local run said
    nothing about the SBOM CI was about to compare. A builder that answers --check is a check
    with a generator attached, and scripts/check_ci_parity.py fails when the two lists drift.
    """
    found = [(p, []) for p in _python_files("check_*.py", root) if not p.endswith("check_all.py")]
    for pattern in ("render_*.py", "build_*.py"):
        for path in _python_files(pattern, root):
            if _supports(path, "--check"):
                found.append((path, ["--check"]))
    return found


def _config() -> dict:
    try:
        with open(CONFIG, encoding="utf-8") as fh:
            return json.load(fh)
    except (OSError, ValueError):
        return {}


def _guard_floor() -> int:
    """How many guards must run. A glob finds a guard that is present; only a count
    notices one that has been deleted from the repository, which is the quieter
    failure of the two.
    """
    try:
        with open(CONFIG, encoding="utf-8") as fh:
            return int(json.load(fh).get("guard_floor", 1))
    except (OSError, ValueError):
        return 1


def _floor() -> int:
    """The number of broken figures the self-test must reject in this repository.

    Written down rather than assumed: a guard that narrows quietly would otherwise
    keep printing a ratio nobody reads. Widening a guard is rewarded, narrowing it
    turns the self-test red.
    """
    try:
        with open(CONFIG, encoding="utf-8") as fh:
            return int(json.load(fh).get("self_test_floor", 1))
    except (OSError, ValueError):
        return 1


def pytest_available() -> bool:
    probe = subprocess.run([sys.executable, "-m", "pytest", "--version"],
                           cwd=ROOT, capture_output=True, text=True)
    return probe.returncode == 0


def unittest_count() -> int:
    """How many tests unittest alone would have run, for the failure message."""
    run = subprocess.run([sys.executable, "-m", "unittest", "discover", "-s", "tests", "-q"],
                         cwd=ROOT, capture_output=True, text=True)
    found = re.search(r"Ran (\d+) test", run.stderr or "")
    return int(found.group(1)) if found else 0


def _tree_state() -> str:
    try:
        return subprocess.run(["git", "status", "--porcelain"], cwd=ROOT,
                              capture_output=True, text=True).stdout
    except OSError:
        return ""


def run_all(verbose: bool = True, profile: str = "local") -> int:
    failures = 0
    # The names, not just the count: a verdict that says "3 guard(s) failed" tells a reader
    # that something is wrong and nothing about what, and a count line read on its own -
    # through a head, a tail or a summary someone pastes into a message - reads as green.
    failed: list[str] = []
    no_subject: list[str] = []
    skipped: list[tuple[str, str]] = []
    excluded_names: list[str] = []
    # A guard that cannot run in this environment is excluded by name with a reason, and the
    # verdict counts it. Excluding silently is how a guard goes dark: the suite still says 49
    # and nobody notices which ones were skipped by a filter.
    excluded = (_config() or {}).get("excluded_%s" % profile) or {}
    suite = guards()
    # An exclusion naming a guard the suite does not have is a typo, and a typo is how a guard
    # goes dark: the filter matches nothing, the guard runs, and the verdict still counts an
    # exclusion. It fails here instead, so the list can only ever name real guards.
    known = {os.path.relpath(path, ROOT) for path, _extra in suite}
    unknown = sorted(name for name in excluded if name not in known)
    if unknown:
        print("\n%d exclusion(s) in the %s profile name a guard the suite does not have: %s"
              % (len(unknown), profile, ", ".join(unknown)), file=sys.stderr)
        return 1
    before = _tree_state()
    for path, extra in suite:
        name = os.path.relpath(path, ROOT)
        if name in excluded:
            print("skip %s  excluded from the %s profile: %s" % (name, profile, excluded[name]))
            excluded_names.append(name)
            continue
        result = _run(path, *extra)
        if result.returncode != 0 and "the following arguments are required" in result.stderr:
            # a guard that needs a fixture or a run directory cannot be called
            # blind; say so instead of pretending it passed or failed
            print("skip %s  needs arguments of its own" % name)
            continue
        if result.returncode == 77:
            line = ((result.stdout or "") + (result.stderr or "")).strip().splitlines()
            declared = ""
            for candidate in line:
                if candidate.startswith("skip:"):
                    declared = candidate.split()[1] if len(candidate.split()) > 1 else ""
            skipped.append((name, declared))
            print("skip %s  %s" % (name, declared or "no dependency named"))
            continue
        if result.returncode != 0:
            failures += 1
            failed.append(name)
            print("FAIL %s" % name, file=sys.stderr)
            for line in (result.stdout + result.stderr).strip().splitlines()[-6:]:
                print("     " + line, file=sys.stderr)
        else:
            tail = (result.stdout or result.stderr).strip().splitlines()
            last = tail[-1] if tail else ""
            # A guard that examined nothing is not a pass: it is a check that has lost its
            # subject and will go on passing forever. Two did exactly that today - a canary
            # test mutating a literal that no longer existed, and a unit guard whose word
            # boundary never matched a percentage followed by a space.
            #
            # This reads the guard's runtime output rather than its source on purpose. A
            # regex over source was tried first and was wrong in both directions: it called
            # two guards counted that were not, and it could not see a guard that prints a
            # count on some paths only. Runtime output measures what happened; source
            # measures what someone wrote.
            if not re.search(r"\d", last):
                no_subject.append(name)
            if verbose:
                print("ok   %s%s" % (name, ("  " + last) if tail else ""))
    # pytest, not unittest, because pytest is what CI runs and the two do not
    # collect the same tests: this suite has 292 pytest tests and unittest
    # discovers 44 of them, so a unittest run would have reported "44 tests" as a
    # pass while 248 tests, red or green, were never looked at. The count and the
    # runner are printed on every run so a smaller suite cannot read as a pass.
    ran = len(guards())
    floor = _guard_floor()
    if ran < floor:
        failures += 1
        failed.append("the guard floor")
        print("FAIL %d guard(s) ran, the floor is %d: a guard is missing from the repository"
              % (ran, floor), file=sys.stderr)
    elif verbose:
        print("ok   %d guard(s) ran (floor %d)" % (ran, floor))
    if pytest_available():
        collect = subprocess.run([sys.executable, "-m", "pytest", "--collect-only",
                                  "-p", "no:cacheprovider"], cwd=ROOT, capture_output=True, text=True)
        found = re.search(r"(\d+) tests? collected", collect.stdout)
        count = found.group(1) if found else "?"
        tests = subprocess.run([sys.executable, "-m", "pytest", "-q", "-p", "no:cacheprovider"],
                               cwd=ROOT, capture_output=True, text=True)
        if tests.returncode != 0:
            failures += 1
            failed.append("the test suite")
            print("FAIL the test suite  %s tests (pytest)" % count, file=sys.stderr)
            for line in (tests.stdout or tests.stderr).strip().splitlines()[-8:]:
                print("     " + line, file=sys.stderr)
        elif verbose:
            print("ok   the test suite  %s tests (pytest)" % count)
    else:
        # Not an ok-with-a-caveat: a suite that loses most of its tests is not green.
        failures += 1
        failed.append("the test suite")
        print("FAIL the test suite  pytest is not installed, and it is the runner CI uses; "
              "unittest collects %d of these tests and would report a pass on the rest"
              % unittest_count(), file=sys.stderr)
    # A skip is honest where the dependency cannot exist in this environment and a failure
    # where it should exist. The environment says which, so the same guard is a skip on a
    # bare box and a red build in a job that installs the dependency.
    expected_deps = set(os.environ.get("PHISHSCOPE_EXPECT", "").replace(",", " ").split())
    expected_deps |= set((_config() or {}).get("expected_dependencies") or [])
    for name, dependency in skipped:
        if dependency and dependency in expected_deps:
            failures += 1
            failed.append(name)
            print("FAIL %s  skipped on %r, which this environment is supposed to provide"
                  % (name, dependency), file=sys.stderr)
    known = set((_config() or {}).get("no_subject_count") or [])
    for name in sorted(set(no_subject) - known):
        failures += 1
        failed.append(name)
        print("FAIL %s  states no count of subjects examined, and it is not on the known list"
              % name, file=sys.stderr)
    for name in sorted(known - set(no_subject)):
        failures += 1
        failed.append(name)
        print("FAIL %s  now states its subject count and is still on the known list - remove it, "
              "so the list only ever shrinks" % name, file=sys.stderr)
    after = _tree_state()
    if after != before:
        changed = sorted({line[3:] for line in after.splitlines()} -
                         {line[3:] for line in before.splitlines()})
        print("\nnote: running the guards rewrote %d file(s): %s"
              % (len(changed), ", ".join(changed[:5])), file=sys.stderr)
    if failures:
        # The verdict is the last line and it names what failed, so no truncation of the
        # detail above it can leave a reader with a green-looking summary.
        print("\n%d guard(s) failed: %s" % (failures, ", ".join(failed)), file=sys.stderr)
        return 1
    print("\nall guards pass, %d skipped, %d expected to run, %d excluded from the %s profile"
          % (len(skipped), len([1 for _n, dep in skipped if dep and dep in expected_deps]),
             len(excluded_names), profile))
    return 0


def _visible_numbers(page: str, limit: int = 8) -> list:
    text = re.sub(r"<script\b.*?</script>", " ", page, flags=re.S | re.I)
    text = re.sub(r"<style\b.*?</style>", " ", text, flags=re.S | re.I)
    text = re.sub(r"<[^>]+>", " ", text)
    seen, out = set(), []
    for match in re.finditer(r"(?<![\w.])(\d{1,4})(?![\w])", text):
        figure = match.group(1)
        if figure in seen:
            continue
        seen.add(figure)
        out.append(figure)
        if len(out) >= limit:
            break
    return out


def _break(page: str, figure: str) -> str:
    """Append a digit to the first place that figure is written in the markup."""
    at = page.find(">" + figure)
    insert = at + 1 + len(figure) if at != -1 else page.find(figure) + len(figure)
    return page[:insert] + "9" + page[insert:]


def self_test() -> int:
    """Prove the guards can fail: break a number, and require at least one to reject it.

    Two routes. A guard that takes --page is pointed at a broken copy. A repository
    whose guard reads the page at its own path is tested by breaking the real page
    for the length of one run and putting it back in a finally block.
    """
    page = os.path.join(ROOT, "docs", "index.html")
    if not os.path.exists(page):
        page = os.path.join(ROOT, "index.html")
    if not os.path.exists(page):
        print("no page to break", file=sys.stderr)
        return 1
    with open(page, encoding="utf-8") as fh:
        original = fh.read()
    figures = _visible_numbers(original)
    if not figures:
        print("no number in the visible text to break", file=sys.stderr)
        return 1

    page_guards = [p for p, _ in guards() if _supports(p, "--page")]
    if page_guards:
        caught = 0
        for figure in figures:
            broken_path = os.path.join(tempfile.mkdtemp(), "index.html")
            with open(broken_path, "w", encoding="utf-8") as fh:
                fh.write(_break(original, figure))
            rejected = any(_run(p, "--page", broken_path).returncode != 0 for p in page_guards)
            shutil.rmtree(os.path.dirname(broken_path), ignore_errors=True)
            if rejected:
                caught += 1
        floor = _floor()
        print("%s %d of %d broken numbers rejected by a page guard (floor %d)"
              % ("ok  " if caught >= floor else "FAIL", caught, len(figures), floor))
        return 0 if caught >= floor else 1

    # No --page route: break the real page once, run every guard, restore it.
    caught = 0
    try:
        for figure in figures:
            with open(page, "w", encoding="utf-8") as fh:
                fh.write(_break(original, figure))
            if any(_run(p, *extra).returncode != 0 for p, extra in guards()):
                caught += 1
    finally:
        with open(page, "w", encoding="utf-8") as fh:
            fh.write(original)
    if caught:
        floor = _floor()
        print("%s %d of %d broken numbers rejected (page restored, floor %d)"
              % ("ok  " if caught >= floor else "FAIL", caught, len(figures), floor))
        return 0 if caught >= floor else 1

    # Some pages are rendered from a committed results file, so the page carries no
    # literal figure to break. Break the number in the file that owns it instead.
    candidates = []
    for pattern in ("bench/results.json", "results/measurement.json", "results/*.json",
                    "eval/results/*.json", "bench/results/summary.json", "runs/*.json",
                    "bench/data/*.json", "eval/*.json"):
        candidates += sorted(glob.glob(os.path.join(ROOT, pattern)))
    for path in candidates[:4]:
        with open(path, encoding="utf-8") as fh:
            data = fh.read()
        # Scramble every digit at once. A guard that ties the page to this file must
        # fail; if it does not, the file is not what the guard reads.
        broken = re.sub(r"\d", "9", data)
        try:
            with open(path, "w", encoding="utf-8") as fh:
                fh.write(broken)
            if any(_run(p, *extra).returncode != 0 for p, extra in guards()):
                print("ok   a guard rejected a scrambled figure file %s (restored)"
                      % os.path.relpath(path, ROOT))
                return 0
        finally:
            with open(path, "w", encoding="utf-8") as fh:
                fh.write(data)
    print("FAIL nothing failed when a number was broken: no guard can fail here",
          file=sys.stderr)
    return 1


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--self-test", action="store_true",
                        help="prove every page guard fails when a number is broken")
    parser.add_argument("--quiet", action="store_true")
    parser.add_argument("--profile", default="local",
                        help="which exclusion list in check_all.json to apply: local (none) or ci")
    args = parser.parse_args(argv)
    if args.self_test:
        return self_test()
    return run_all(verbose=not args.quiet, profile=args.profile)


if __name__ == "__main__":
    sys.exit(main())
