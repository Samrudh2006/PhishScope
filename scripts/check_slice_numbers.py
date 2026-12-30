"""Fails when docs/EXTERNAL.md's slice table disagrees with eval/results/slice_transfer.json.

The slice table is the one measurement on that page whose inputs are fetched, so
it is the one most likely to be quoted from a run nobody can repeat. It was
reported at 46.5/36.5 for a day after the model moved to 49.5/39.5. Every cell is
now recomputed here from the committed results file, and the numbers that stood
in the old table are refused, so a revert fails instead of passing quietly.

    python3 scripts/check_slice_numbers.py
"""

from __future__ import annotations

import collections
import json
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PAGE = os.path.join(ROOT, "docs", "EXTERNAL.md")

# The pre-refit table. None of it may come back: it was reported as current.
RETIRED = ["flagged at 46.5", "0.965 | 933", "0.925 | 933", "| 193 |", "| 185 |",
           "0.0064", "thread at 47", "read 0.925 and 0.815"]


def row(block: dict) -> str:
    return (f"| {block['phishing_n']} | {block['flagged']} | {block['recall']:.3f} | "
            f"{block['benign_n']} | {block['benign_flagged']} | {block['benign_fpr']:.4f} |")


def main() -> int:
    with open(os.path.join(ROOT, "eval", "results", "slice_transfer.json"), encoding="utf-8") as fh:
        data = json.load(fh)
    page = open(PAGE, encoding="utf-8").read()

    packed = data["packed_slice"]["at_line"]
    excluded = data["excluded_slice"]["at_line"]
    at_70 = (data["packed_slice"]["at_no_model_constant"]["recall"],
             data["excluded_slice"]["at_no_model_constant"]["recall"])
    benign = data["benign"]
    fps = benign["false_positives_at_line"]
    code_counts = collections.Counter(c for r in fps for c in r.get("codes", []))
    missed = [r for r in data["excluded_slice"]["messages"]
              if r.get("score", 0) < excluded["line"]]

    required = {
        "line label": f"flagged at {data['thresholds']['malicious']}",
        "packed row": row(packed),
        "excluded row": row(excluded),
        "constant row": f"{at_70[0]:.3f} and {at_70[1]:.3f}",
        "benign count": f"{benign['n']} messages from public Apache list archives",
        "highest benign score": f"the highest at {max(r['score'] for r in benign['messages'])}",
        "return-path count": f"{code_counts['return_path_mismatch']} of the {len(fps)} carry",
        "missed just under the line":
            f"{sum(1 for r in missed if r['score'] >= 40)} of the {len(missed)} sit at 41 to 48",
    }
    missing = {name: needle for name, needle in required.items() if needle not in page}
    # A number is retired because it was wrong, not because it is old. When a measurement
    # comes back to a value that was once retired, that value is current and the page is
    # right to state it - so a retired fragment that appears inside a recomputed value
    # is not stale.
    stale = [item for item in RETIRED if item in page
             and not any(item in value for value in required.values())]

    print(f"slice figures checked: {len(required)}, retired figures checked: {len(RETIRED)}")
    if missing:
        print("page does not carry the recomputed value:")
        for name, needle in missing.items():
            print(f"  {name}: expected {needle!r}")
    if stale:
        print("page still carries a retired figure:")
        for item in stale:
            print("  " + item)
    if missing or stale:
        return 1
    print("docs/EXTERNAL.md slice table matches eval/results/slice_transfer.json: "
          "%d figure(s) checked, %d retired figure(s) refused" % (len(required), len(RETIRED)))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
