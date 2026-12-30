"""Fails when docs/EXTERNAL.md's relay-rewrite table disagrees with its results file.

The table states a trade - what a rule would save and what it would cost - and a
trade is exactly the kind of claim that reads fine while being wrong. Every cell is
recomputed here from eval/results/relay_rewrite.json, including the cost side, and
the figures from the earlier run are refused so a revert fails instead of passing.

Two kinds of claim, checked two ways, and the difference is deliberate. A table row is a row:
it is compared whole, built by the same helper the generator uses, so a number in the wrong row
fails. A sentence is prose: the figure in it is checked for presence, because a sentence has no
cells to put it in and demanding a position would mean pinning the words around it. Presence is
the right tool for prose and the wrong one for a table, and this guard used it for both until a
mutation showed the difference.

    python3 scripts/check_relay_numbers.py
"""

from __future__ import annotations

import json
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PAGE = os.path.join(ROOT, "docs", "EXTERNAL.md")
RESULTS = os.path.join(ROOT, "eval", "results", "relay_rewrite.json")

# Figures this table carried in an earlier draft. None may come back.
RETIRED = ["saved 24", "5 of 150 to 0 FPs", "0.9173"]


def row(label: str, labels: dict, modern=None) -> str:
    """One row of the relay table, from the measured blocks.

    Shared with scripts/render_relay_table.py so the generator and this guard cannot
    disagree about how a count or a rate is written.
    """
    ham, spam, phish = labels["ham"], labels["spam"], labels["phishing"]
    return ("| %s | %s of %s | %.2f%% | %s of %s | %s of %s | %.4f |"
            % (label,
               "{:,}".format(ham["flagged"]), "{:,}".format(ham["pos"] + ham["neg"]),
               100 * ham["fpr"],
               "{:,}".format(spam["flagged"]), "{:,}".format(spam["pos"] + spam["neg"]),
               "{:,}".format(phish["flagged"]), "{:,}".format(phish["pos"] + phish["neg"]),
               phish["recall"]))


def main() -> int:
    data = json.load(open(RESULTS, encoding="utf-8"))
    page = open(PAGE, encoding="utf-8").read()
    labels = data["by_label"]
    ham_before, ham_after = labels["ham"]["before"], labels["ham"]["after"]
    spam_before, spam_after = labels["spam"]["before"], labels["spam"]["after"]
    phish_before = labels["phishing"]["before"]
    modern_before = data["modern_slice"]["before"]
    modern_after = data["modern_slice"]["after"]

    required = {
        "as-shipped ham cell": "%s of %s" % ("{:,}".format(ham_before["flagged"]), "{:,}".format(ham_before["pos"] + ham_before["neg"])),
        "as-shipped ham rate": "%.2f%%" % (100 * ham_before["fpr"]),
        "exempted ham cell": "%s of %s" % ("{:,}".format(ham_after["flagged"]), "{:,}".format(ham_after["pos"] + ham_after["neg"])),
        "exempted ham rate": "%.2f%%" % (100 * ham_after["fpr"]),
        "spam cells": "%s of %s" % ("{:,}".format(spam_before["flagged"]), "{:,}".format(spam_before["pos"] + spam_before["neg"])),
        "spam after": "%s of %s" % ("{:,}".format(spam_after["flagged"]), "{:,}".format(spam_after["pos"] + spam_after["neg"])),
        "phishing cell": "%s of %s" % ("{:,}".format(phish_before["flagged"]), "{:,}".format(phish_before["pos"] + phish_before["neg"])),
        "recall": "%.4f" % phish_before["recall"],
        "saved count": "%d false positives" % len(data["saved_false_positives"]),
        "lost count": "%d" % len(data["lost_true_positives"]),
        "list-header messages": "{:,}".format(data["messages_with_list_headers"]),
        "phishing with list headers": "%d phishing messages in the split" % data["phishing_with_list_headers"],
        "exemptible phishing": "%d of them would take the exemption" % len(data["phishing_exemptible"]),
        "modern before": "%d of %d" % (modern_before["fp"], modern_before["neg"]),
        "modern after": "%d" % modern_after["fp"],
    }

    # The table is checked as whole rows, not as numbers that appear somewhere on the page.
    # Checking presence let a mutated cell pass: "13 of 1,475" changed to 14 was accepted,
    # because 14 of 1,475 is also the as-shipped cell two lines above. A number that is on the
    # page but in the wrong row is the failure this guard exists to catch.
    before_labels = {name: block["before"] for name, block in labels.items()}
    after_labels = {name: block["after"] for name, block in labels.items()}
    expected_rows = {
        "as shipped": row("as shipped", before_labels),
        "with the relay exemption": row("with the relay exemption", after_labels),
    }
    missing = {name: needle for name, needle in required.items() if needle not in page}
    for name, expected in expected_rows.items():
        if expected not in page:
            missing["table row %r" % name] = expected
    stale = [item for item in RETIRED if item in page]

    print("relay figures checked: %d, table rows checked: %d, retired figures checked: %d"
          % (len(required), len(expected_rows), len(RETIRED)))
    if missing:
        print("page does not carry the recomputed value:")
        for name, needle in missing.items():
            print("  %s: expected %r" % (name, needle))
    if stale:
        print("page still carries a retired figure:")
        for item in stale:
            print("  " + item)
    if missing or stale:
        return 1
    print("docs/EXTERNAL.md relay table matches eval/results/relay_rewrite.json: "
          "%d figure(s) checked, %d retired figure(s) refused" % (len(required), len(RETIRED)))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
