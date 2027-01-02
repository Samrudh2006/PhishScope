#!/usr/bin/env python3
"""The console's runtime start adds up, and its two floors follow from the numbers in the file.

The figures in eval/results/runtime_start.json were measured in a browser, so no script can
re-measure them. What a script can do is refuse a record that does not add up, and refuse one
whose stated floors do not follow from its own measurements - the two ways this kind of record
goes wrong. A part edited by hand breaks a sum; a floor edited to look better breaks the
subtraction that produced it.

    python3 scripts/check_runtime_start.py

What it does not cover: whether the measurements are right. One machine, one browser, one network,
one run per point - the record says so, and this check cannot improve on that.
"""

from __future__ import annotations

import json
import os
import re
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
RECORD = os.path.join(ROOT, "eval", "results", "runtime_start.json")
ENGINE = os.path.join(ROOT, "docs", "engine.js")
SUMS = {"page_ms": "ready_ms", "fetch_ms": "ready_ms", "after_fetch_ms": "ready_ms"}
SPIKE_PARTS = ("script_ms", "loadPyodide_ms", "mkdir_ms", "module_fetch_ms", "write_ms", "import_ms")
TOLERANCE = 2  # milliseconds, for rounding in the record


def mount_count() -> int:
    text = open(ENGINE, encoding="utf-8").read()
    block = text[text.index("const MODULES = ["):]
    return len(re.findall(r'"([a-z_]+)"', block[: block.index("];")]))


def main() -> int:
    with open(RECORD, encoding="utf-8") as fh:
        record = json.load(fh)
    problems = []

    for shape in ("cold", "warm"):
        point = record["console"][shape]
        total = sum(point[part] for part in SUMS)
        if abs(total - point["ready_ms"]) > TOLERANCE:
            problems.append(
                "console %s: page %d + fetch %d + after fetch %d = %d, and the record says the "
                "first verdict took %d ms - a stack that does not sum is a part that was edited "
                "or a total that was" % (shape, point["page_ms"], point["fetch_ms"],
                                         point["after_fetch_ms"], total, point["ready_ms"]))
        spike = record["spike"][shape]
        spike_total = sum(spike[part] for part in SPIKE_PARTS)
        if abs(spike_total - spike["total_ms"]) > TOLERANCE:
            problems.append("spike %s: the parts sum to %d and the record says %d"
                            % (shape, spike_total, spike["total_ms"]))

    # The floors have to be derived from the file, not asserted beside it.
    warm_spike = record["spike"]["warm"]
    cached_fetch = warm_spike["cached_fetch_ms"]
    derived_pyodide = warm_spike["loadPyodide_ms"] - cached_fetch
    stated = record["floors"]["inside_pyodide_ms"]
    if abs(derived_pyodide - stated) > 40:
        problems.append("the Pyodide floor says %d ms; the warm loadPyodide is %d ms and the warm "
                        "fetch inside it is %d ms, which leaves %d"
                        % (stated, warm_spike["loadPyodide_ms"], cached_fetch, derived_pyodide))
    if record["floors"]["engine_imports_ms"] != warm_spike["import_ms"]:
        problems.append("the engine-import floor says %d ms and the warm import step is %d ms"
                        % (record["floors"]["engine_imports_ms"], warm_spike["import_ms"]))

    mounted = record["after_mount_cut"]["modules_mounted"]
    if mounted != mount_count():
        problems.append("the record says %d modules are mounted and docs/engine.js lists %d"
                        % (mounted, mount_count()))

    if problems:
        for problem in problems:
            print("PROBLEM " + problem)
        return 1
    print("ok  runtime_start: 4 stacks sum, the Pyodide floor follows from the warm loadPyodide "
          "minus its cached fetch (%d ms), the import floor is the measured import step (%d ms), "
          "and the mounted count matches docs/engine.js (%d)"
          % (stated, record["floors"]["engine_imports_ms"], mounted))
    return 0


if __name__ == "__main__":
    sys.exit(main())
