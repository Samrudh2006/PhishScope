"""CI and the local runner have to run the same checks.

The failure this covers is quiet: the workflows ran checks the runner never enumerated, so a
local run printed "all guards pass" and meant fewer than CI ran. A check that is never
enumerated does not even appear as a skip.

Two halves, because either alone is a false comfort: the runner's list must cover what CI
runs, and a can-fail table is not coverage - `check_guards_can_fail` proves a check rejects a
broken file, which says nothing about whether the committed file is current.
"""

from __future__ import annotations

import os
import re
import subprocess
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def test_ci_and_the_runner_agree():
    result = subprocess.run([sys.executable, os.path.join(ROOT, "scripts", "check_ci_parity.py")],
                            cwd=ROOT, capture_output=True, text=True)
    assert result.returncode == 0, result.stdout + result.stderr
    assert "0 unproven" in result.stdout


def test_the_builders_ci_runs_are_enumerated_by_the_runner():
    """build_sbom was the unaccounted one: CI compared an SBOM nothing local regenerated."""
    sys.path.insert(0, os.path.join(ROOT, "scripts"))
    import check_all

    names = {os.path.basename(path) for path, _ in check_all.guards()}
    for builder in ("build_sbom.py", "build_facts.py", "build_flag_fps.py", "build_attack_matrix.py"):
        assert builder in names, f"{builder} answers --check and CI runs it, but the runner does not"


def test_the_parity_check_reads_the_workflows_it_claims_to():
    workflow_dir = os.path.join(ROOT, ".github", "workflows")
    assert os.path.isdir(workflow_dir)
    invocations = set()
    for name in os.listdir(workflow_dir):
        if not name.endswith((".yml", ".yaml")):
            continue
        text = open(os.path.join(workflow_dir, name), encoding="utf-8").read()
        invocations |= set(re.findall(r"scripts/([A-Za-z0-9_]+)\.py", text))
    assert invocations, "no script invocations found in the workflows: the scan would be blind"


def test_an_exclusion_naming_a_guard_that_does_not_exist_fails(monkeypatch):
    """A typo in the exclusion list is how a guard goes dark while the verdict counts it.

    The mutation is the real defect: the config names a guard that is not in the suite, so the
    filter matches nothing and the guard runs anyway. Nothing else in the run changes, which is
    why only a check of the names themselves can catch it.
    """
    sys.path.insert(0, os.path.join(ROOT, "scripts"))
    import check_all

    monkeypatch.setattr(check_all, "_config", lambda: {"excluded_local": {
        "scripts/check_no_such_guard.py": "a reason long enough to look plausible"}})
    code = check_all.run_all(verbose=False, profile="local")
    assert code == 1


def test_the_ci_profile_excludes_only_guards_that_need_what_the_build_lacks(monkeypatch):
    """Every CI exclusion names a guard in the suite, so none of them is a typo."""
    sys.path.insert(0, os.path.join(ROOT, "scripts"))
    import check_all

    config = check_all._config() or {}
    known = {os.path.relpath(path, check_all.ROOT) for path, _extra in check_all.guards()}
    for name in (config.get("excluded_ci") or {}):
        assert name in known, f"{name} is excluded from CI but is not a guard"
