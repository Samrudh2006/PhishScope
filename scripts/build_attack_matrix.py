"""Generate docs/ATTACK-MATRIX.md from the mapping and the measured results.

The mapping (docs/attack-mapping.json) says which signal speaks to which technique.
This script refuses to publish a mapping that has drifted from the code: every covered
row must cite a function that still exists here, and every gap must say what it would
take. The measured column is filled from committed results only - a signal with no
committed measurement prints "-" rather than an estimate.

    python scripts/build_attack_matrix.py            # write the page
    python scripts/build_attack_matrix.py --check     # fail if the page is stale
"""
from __future__ import annotations

import argparse
import importlib
import json
import os
import re
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT not in sys.path:
    # Run as `python scripts/build_attack_matrix.py`, Python puts scripts/ on the
    # path and not the repository root, so `import phishscope` fails in a clone that
    # has not been installed - which is exactly how CI runs it.
    sys.path.insert(0, ROOT)
try:
    from phishscope.atomic_io import write_text
except ImportError:  # run from scripts/ with the package not yet on the path
    import os as _os, sys as _sys
    _sys.path.insert(0, _os.path.dirname(_os.path.dirname(_os.path.abspath(__file__))))
    from phishscope.atomic_io import write_text

MAPPING = os.path.join(ROOT, "docs", "attack-mapping.json")
METRICS = os.path.join(ROOT, "eval", "results", "metrics.json")
URLS = os.path.join(ROOT, "eval", "results", "external_urls.json")
OUT = os.path.join(ROOT, "docs", "ATTACK-MATRIX.md")

TECHNIQUE = re.compile(r"^T\d{4}(\.\d{3})?$")
SIGNALS = ("verdict", "links", "attachments", "brand")


def load(path):
    with open(path, encoding="utf-8") as handle:
        return json.load(handle)


def cited_function_exists(evidence: str) -> str | None:
    if "." not in evidence:
        return "%s is not module.function" % evidence
    module_name, function_name = evidence.split(".", 1)
    try:
        module = importlib.import_module("phishscope." + module_name)
    except ImportError as exc:
        return "phishscope.%s does not import: %s" % (module_name, exc)
    if not callable(getattr(module, function_name, None)):
        return "phishscope.%s has no callable %s" % (module_name, function_name)
    return None


def measured(row: dict, facts: dict) -> str:
    """What is measured for this row, from committed results only."""
    kind = row.get("measured", "none")
    if kind == "corpus":
        pooled = facts["corpus"]
        return ("precision %.3f, recall %.3f on %d held-out message(s); %.2f%% of legitimate "
                "mail flagged" % (pooled["precision"], pooled["recall"], pooled["n"],
                                  100 * pooled["ham_false_positive_rate"]))
    if kind == "urls":
        phish, benign = facts["urls"]["phishing"], facts["urls"]["benign"]
        return ("%.1f%% of %d phishing URLs flagged at a score of 10, %.1f%% of %d top-100k "
                "domains" % (100 * phish["flag_rate"], phish["n"],
                             100 * benign["flag_rate"], benign["n"]))
    if kind == "brand":
        phish = dict(facts["urls"]["phishing"]["top_flags"]).get("brand_lookalike_host", 0)
        benign = dict(facts["urls"]["benign"]["top_flags"]).get("brand_lookalike_host", 0)
        return ("`brand_lookalike_host` on %d of %d phishing URLs and %d of %d benign"
                % (phish, facts["urls"]["phishing"]["n"], benign, facts["urls"]["benign"]["n"]))
    return "-"


def validate(mapping: dict) -> list[str]:
    problems = []
    for index, row in enumerate(mapping["rows"]):
        where = "row %d (%s)" % (index + 1, row.get("technique"))
        if not TECHNIQUE.match(row.get("technique", "")):
            problems.append("%s: not an ATT&CK technique id" % where)
        if row.get("claim") not in ("covered", "partial", "none"):
            problems.append("%s: claim must be covered, partial or none" % where)
        if row.get("claim") == "none":
            if row.get("signal") or row.get("evidence"):
                problems.append("%s: a gap must not cite a signal" % where)
            if not row.get("detail"):
                problems.append("%s: a gap must say what it would take" % where)
            continue
        if row.get("signal") not in SIGNALS:
            problems.append("%s: signal %r is not one of %s"
                            % (where, row.get("signal"), list(SIGNALS)))
        reason = cited_function_exists(row.get("evidence") or "")
        if reason:
            problems.append("%s: %s" % (where, reason))
        if not row.get("detail"):
            problems.append("%s: a covered row must say what the signal measures" % where)
    return problems


def render(mapping: dict, facts: dict) -> str:
    groups = [
        ("Covered", [r for r in mapping["rows"] if r["claim"] == "covered"]),
        ("Partial", [r for r in mapping["rows"] if r["claim"] == "partial"]),
        ("Not covered", [r for r in mapping["rows"] if r["claim"] == "none"]),
    ]
    lines = []
    add = lines.append
    add("# PhishScope: ATT&CK coverage matrix")
    add("")
    add("Generated by `scripts/build_attack_matrix.py` from `docs/attack-mapping.json`,")
    add("`eval/results/metrics.json` and `eval/results/external_urls.json`. Do not edit by")
    add("hand: `--check` fails in CI when this page and the repository disagree.")
    add("")
    add("## How to read this")
    add("")
    add("A phishing triage tool reads one message. It can say what the message does and")
    add("what it pretends to be; it cannot say what happened after someone clicked. The")
    add("table is drawn on that boundary rather than around it.")
    add("")
    add("**Covered** means a signal in this repository speaks to the technique, and the row")
    add("names the function that produces it. **Partial** means it sees part of the")
    add("technique and the row says which part it cannot see. **Not covered** is the honest")
    add("half: techniques a message could speak to and this tool does not, each with what")
    add("it would take.")
    add("")
    add("The measured column is filled from committed results only. A row with no")
    add("committed measurement prints `-` rather than an estimate, because an estimate in")
    add("this column would read as a measurement.")
    add("")
    for title, rows in groups:
        add("## %s: %d row(s)" % (title, len(rows)))
        add("")
        if not rows:
            add("None.")
            add("")
            continue
        add("| Technique | Name | Signal | What it measures | Measured |")
        add("| --- | --- | --- | --- | --- |")
        for row in rows:
            if row["claim"] == "none":
                add("| %s | %s | - | %s | - |"
                    % (row["technique"], row["name"], row["detail"]))
            else:
                add("| %s | %s | `%s` | %s | %s |"
                    % (row["technique"], row["name"], row["signal"], row["detail"],
                       measured(row, facts)))
        add("")
    add("## The numbers behind the measured column")
    add("")
    pooled = facts["corpus"]
    add("| Fact | Value |")
    add("| --- | --- |")
    add("| Held-out messages | %d (%d phishing, %d spam, %d legitimate) |"
        % (pooled["n"], pooled["phishing"], pooled["spam"], pooled["ham"]))
    add("| Precision / recall / F1 | %.4f / %.4f / %.4f |"
        % (pooled["precision"], pooled["recall"], pooled["f1"]))
    add("| Legitimate mail flagged | %.2f%% |" % (100 * pooled["ham_false_positive_rate"]))
    add("| URL set | %d phishing (OpenPhish), %d benign (Tranco top-100k) |"
        % (facts["urls"]["phishing"]["n"], facts["urls"]["benign"]["n"]))
    add("")
    return "\n".join(lines)


def main(argv=None) -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--check", action="store_true")
    args = parser.parse_args(argv)

    mapping = load(MAPPING)
    problems = validate(mapping)
    if problems:
        for problem in problems:
            print("mapping: %s" % problem, file=sys.stderr)
        return 1
    facts = {"corpus": load(METRICS)["test_pooled"], "urls": load(URLS)}
    page = render(mapping, facts)

    if args.check:
        try:
            with open(OUT, encoding="utf-8") as handle:
                current = handle.read()
        except OSError:
            print("docs/ATTACK-MATRIX.md is missing; run scripts/build_attack_matrix.py",
                  file=sys.stderr)
            return 1
        if current != page:
            print("docs/ATTACK-MATRIX.md is stale; run scripts/build_attack_matrix.py",
                  file=sys.stderr)
            return 1
        print("ATTACK-MATRIX.md matches the mapping and the measured results (%d rows)"
              % len(mapping["rows"]))
        return 0

    write_text(OUT, page)
    print("wrote %s (%d rows)" % (os.path.relpath(OUT, ROOT), len(mapping["rows"])))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
