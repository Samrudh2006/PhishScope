"""Regenerate every committed artefact the docs name, in the one order that works.

Why this is a script and not a paragraph: a rule change moves the scores, which move
the metrics, the figures, the header drawing, the README cells and the built pages,
and the order is not recoverable from any one document. When the order lived in
nobody's head, a rule change could only be landed by running generators until the
guards stopped complaining - and the first time that was tried, the gate refused on
fourteen guards and the change was reverted rather than shipped half-regenerated.

Two modes:

    python3 scripts/regen_all.py           # regenerate
    python3 scripts/regen_all.py --check   # regenerate, then require a clean tree

--check is the assertion that matters. Run from a clean checkout, it regenerates
everything and then requires `git status --porcelain` to be empty: if the committed
files are the product of these generators in this order, the tree does not move. A
hand edit, a missing step or a wrong order all show up as a named path. Exit 3 when
the corpus pack is absent, because then the run cannot see the numbers it regenerates
and must not report success.

The pack is not committed (702 MB of third-party corpora), so CI cannot run this; it
is a maintainer check, and a machine without data/pack gets exit 3 rather than a green
line about nothing.

What the first run found, on a clean tree at dd1c039 with the committed weights: the
numbers came out identical - precision 0.9667, recall 0.9186, F1 0.942, ham false
positives 0.95%, cutoff 51 - and twelve committed files still moved. Three causes,
each its own small job, none of them a wrong number:

  * eval/results/score_timing.json and web/static/data/replay.json carry measured
    wall-clock times, so they cannot be byte-identical between two runs. Either they
    are excluded from the comparison or the times are rounded before they are written.
  * phishscope/weights.json is a fit from before aabd097 removed a stray file from the
    dev split, so a refit today reads 11,674 rows and moves the intercept in the fifth
    decimal. docs/METHOD.md records it as the one row a refit cannot reproduce.
  * scripts/build_flag_fps.py takes an explicit --write or --check, so the run without
    an argument failed and the page it owns was left alone.

Until the first is settled, --check reports those paths every time. That is the
finding, not a false alarm: a check that cannot be byte-identical must say which files
cannot be, and why.
"""

from __future__ import annotations

import os
import subprocess
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

# (label, argv). Order is load-bearing: the fit reads cached evidence and the score
# cache is keyed on the engine fingerprint, so a fit after a score leaves every row
# tagged with the previous model. Figures and the header drawing read the results
# files, the pages read the figures, and the published cells are rendered last so they
# see every number the run moved.
STEPS = [
    # The fit is NOT in the default run, and this is the one deliberate exception.
    # phishscope/weights.json was fitted before aabd097 removed a stray file from the
    # dev split, so a refit today reads 11,674 dev rows instead of 11,675 and moves the
    # intercept in the fifth decimal; docs/METHOD.md records that as the one row a
    # refit cannot reproduce, and shipping a refit is its own decision with its own
    # measurement. Pass --fit to run it and see the difference.
    ("score", ["scripts/score_pack.py", "--pack", "data/pack",
               "--cache", "eval/results/scores.jsonl"]),
    ("report", ["scripts/report_eval.py"]),
    ("cross-corpus", ["scripts/cross_corpus.py"]),
    ("calibration", ["scripts/calibration.py", "--neutralise"]),
    # No --direction: that flag replaces the whole cross_corpus block with one
    # direction, which is how a two-direction file became a one-direction file.
    ("ablation", ["scripts/baseline_ablation.py", "--only", "both"]),
    ("manifest", ["scripts/build_manifest.py"]),
    ("test-count", ["scripts/test_count.py"]),
    ("figures", ["scripts/render_figures.py"]),
    ("header", ["scripts/build_header_svg.py"]),
    ("charts", ["scripts/build_landing_charts.py"]),
    ("attack-matrix", ["scripts/build_attack_matrix.py"]),
    ("comparison", ["scripts/build_comparison.py", "--write"]),
    ("flag-fps", ["scripts/build_flag_fps.py", "--write"]),
    ("facts", ["scripts/build_facts.py"]),
    ("site", ["scripts/build_site.py", "--pack", "data/pack", "--site", "web/static"]),
    ("cells", ["scripts/render_published_numbers.py", "--write"]),
]


FIT = ["scripts/fit_weights.py", "--scores", "eval/results/scores.jsonl",
       "--out", "phishscope/weights.json"]


def run(label: str, argv: list[str]) -> int:
    print("== %s" % label, flush=True)
    proc = subprocess.run([sys.executable] + argv, cwd=ROOT)
    if proc.returncode != 0:
        print("regen_all: %s failed with exit %d - stopping, because a later step "
              "would publish numbers this one did not produce" % (label, proc.returncode),
              file=sys.stderr)
    return proc.returncode


# Paths that cannot be byte-identical between two runs, named with the reason, so a green
# --check means "everything that can reproduce, does" rather than "twelve files move and
# nobody looked". Each entry is a claim about the file: an entry that starts reproducing
# should be removed the next time someone reads this list.
EXPECTED = {
    "eval/results/score_timing.json":
        "carries measured wall-clock scoring times, which differ between runs by design",
    "web/static/data/replay.json":
        "carries the replay tab's measured per-message timings, same reason",
}


def dirty() -> list[str]:
    out = subprocess.run(["git", "status", "--porcelain"], cwd=ROOT,
                         capture_output=True, text=True)
    return [line for line in out.stdout.splitlines() if line.strip()]


def main() -> int:
    check = "--check" in sys.argv
    if not os.path.exists(os.path.join(ROOT, "data", "pack", "summary.json")):
        print("regen_all: no data/pack in this checkout, so nothing can be regenerated. "
              "This is exit 3, not a pass.", file=sys.stderr)
        return 3
    before = dirty()
    if check and before:
        print("regen_all --check needs a clean tree to start; these paths are already "
              "modified:\n  " + "\n  ".join(before), file=sys.stderr)
        return 2
    steps = list(STEPS)
    if "--fit" in sys.argv:
        steps.insert(0, ("fit", FIT))
    for label, argv in steps:
        code = run(label, argv)
        if code != 0:
            return code
    if not check:
        print("regen_all: done")
        return 0
    after = dirty()
    expected = [line for line in after if line[3:].strip() in EXPECTED]
    unexplained = [line for line in after if line[3:].strip() not in EXPECTED]
    for line in expected:
        print("expected to move: %s - %s" % (line[3:].strip(), EXPECTED[line[3:].strip()]))
    if unexplained:
        print("regen_all --check: the tree moved. These committed files are not the "
              "product of this script in this order:\n  " + "\n  ".join(unexplained),
              file=sys.stderr)
        return 1
    print("regen_all --check: ran all %d steps; nothing moved that was not declared "
          "(%d declared)" % (len(steps), len(expected)))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
