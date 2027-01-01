"""A declaration that a guard cannot run because a dependency is missing is checked both ways.

check_all.json declares check_misp_export as having no failure case because the exporter needs
pymisp. That is true in a build without pymisp and false on a box that has it - and it was false on
a box that had it, which made check_guards_can_fail fail for a reason that was nobody's fault and
told a lane to fix the wrong thing.

Each assertion below says which direction it covers, so a reader knows the test is not merely "the
guard passes": the case runs where the dependency is present, and the declaration holds where it is
absent.
"""
from __future__ import annotations

import json
import os
import sys
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
sys.path.insert(0, os.path.join(ROOT, "scripts"))

import check_guards_can_fail as harness  # noqa: E402

CONFIG = {
    "no_failure_case": ["check_misp_export", "render_published_numbers"],
    "no_failure_case_conditional": {"check_misp_export": {"requires": "pymisp", "why": "x" * 40}},
}


def find_without(module):
    """A find_spec that reports only one module as missing, so nothing else is disturbed."""
    return lambda name: None if name == module else object()


class DependencyPresent(unittest.TestCase):
    """Direction one: the dependency is installed, so the case is what covers the guard."""

    def test_the_declaration_is_not_in_force(self):
        _all, conditional, in_force = harness.effective_declarations(
            CONFIG, find_spec=find_without("nothing_is_missing_here"))
        self.assertIn("check_misp_export", conditional, "the config still declares it conditionally")
        self.assertNotIn("check_misp_export", in_force,
                         "with the dependency installed the declaration must not be in force, so "
                         "the case that ran is what covers the guard")

    def test_the_case_names_the_dependency_it_needs(self):
        gated = [case for case in harness.CASES if len(case) > 3 and case[3] == "pymisp"]
        self.assertTrue(gated, "check_misp_export's case must name pymisp as the module it needs")
        self.assertIn("scripts/check_misp_export.py", gated[0][1],
                      "the gated case must be the one that runs check_misp_export")


class DependencyAbsent(unittest.TestCase):
    """Direction two: the dependency is missing, so the declaration is what covers the guard."""

    def test_the_declaration_is_in_force(self):
        _all, _conditional, in_force = harness.effective_declarations(
            CONFIG, find_spec=find_without("pymisp"))
        self.assertIn("check_misp_export", in_force,
                      "without the dependency the declaration is the only thing covering the "
                      "guard, so it has to be in force")

    def test_a_guard_declared_conditionally_is_also_in_the_plain_list(self):
        config = json.load(open(os.path.join(ROOT, "scripts", "check_all.json"), encoding="utf-8"))
        conditional = config.get("no_failure_case_conditional") or {}
        self.assertTrue(conditional, "the shipped config declares nothing conditionally")
        for name, entry in conditional.items():
            self.assertIn(name, config.get("no_failure_case") or [],
                          "%s is conditional, so the environment where its dependency is missing "
                          "needs it in no_failure_case as well" % name)
            self.assertTrue(entry.get("requires"), "%s names no dependency" % name)


if __name__ == "__main__":
    unittest.main()
