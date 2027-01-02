#!/usr/bin/env python3
"""Per-corpus transfer: every held-out pair, not the aggregate.

The published cross-corpus table has two cells, both pooled: "phishing_pot -> Nazario" and back.
Nazario is five sources in one bag, and the per-source table beside it says those five do not
transfer alike - recall 0.824, 0.855, 0.827, 0.925, 0.500. The pooled AUC of 0.868 is therefore
the average of a source that transfers and a source that mostly does not, and nothing in the
repository measured the difference.

This does: six phishing sources held out in turn against four ham sources held out in turn, 24
cells, each trained on the dev rows of every other corpus and tested on the test rows of the two
held out. The threshold is the one fitted on the training rows and is never retuned inside a cell,
across cells, or to improve an aggregate.

A cell with 45 messages is a cell that cannot resolve, and the interval it produces is printed
with it: a wide interval is the honest content of that cell, not a reason to leave it out.

    python3 scripts/transfer_matrix.py --out eval/results/transfer_matrix.json
    python3 scripts/transfer_matrix.py --cells 1        # one cell, for timing
"""

from __future__ import annotations

import argparse
import json
import os
import sys
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from scripts.cross_corpus import bootstrap, fit_and_eval, load  # noqa: E402

PHISHING = ["phishing_pot", "nazario_0", "nazario_1", "nazario_2", "nazario_3", "nazario_2005"]
HAM = ["spamassassin_easy_ham", "spamassassin_easy_ham_2", "spamassassin_hard_ham", "modern_ham"]

# The codes the published cross-corpus check excludes, unchanged: they are the ones that describe
# the absence of a header or the shape of a body rather than anything the message did.
EXCLUDE = {"no_auth_headers", "spf_absent", "dkim_unsigned", "dmarc_none", "spf_none",
           "html_only", "empty_body", "iframe", "link_flood", "subject_exclaim",
           "many_link_domains", "null_return_path", "suspicious_vocabulary"}


def split_counts(rows: list[dict]) -> dict:
    out: dict[str, dict] = {}
    for row in rows:
        source = row["source"]
        out.setdefault(source, {"dev": 0, "test": 0, "label": row["label"]})
        out[source][row.get("split", "?")] = out[source].get(row.get("split", "?"), 0) + 1
    return out


def _means(cells: dict, part: int) -> dict:
    """Mean AUC per ham source (part=1) or per phishing source (part=0), over the cells that ran."""
    groups: dict[str, list[float]] = {}
    for name, cell in cells.items():
        if "cannot_decide" in cell:
            continue
        groups.setdefault(name.split("__")[part], []).append(float(cell["test_auc"]))
    return {key: round(sum(values) / len(values), 4) for key, values in sorted(groups.items())}


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--scores", default="eval/results/scores.jsonl")
    parser.add_argument("--out", default="eval/results/transfer_matrix.json")
    parser.add_argument("--cells", type=int, default=0, help="stop after this many cells (timing)")
    parser.add_argument("--seed", type=int, default=20261228)
    args = parser.parse_args()

    rows = load(args.scores)
    counts = split_counts(rows)
    by_source: dict[str, list[dict]] = {}
    for row in rows:
        by_source.setdefault(row["source"], []).append(row)

    def dev(sources):
        return [r for s in sources for r in by_source.get(s, []) if r.get("split") == "dev"]

    def test(sources):
        return [r for s in sources for r in by_source.get(s, []) if r.get("split") == "test"]

    cells: dict[str, dict] = {}
    started = time.time()
    for p in PHISHING:
        for h in HAM:
            name = "%s__%s" % (p, h)
            train = dev([s for s in PHISHING if s != p] + [s for s in HAM if s != h])
            held = test([p]) + test([h])
            if not train or not held or not test([p]) or not test([h]):
                cells[name] = {"cannot_decide": "no dev rows to train on or no test rows to score",
                               "train_rows": len(train), "test_rows": len(held),
                               "phishing_test_rows": len(test([p])),
                               "ham_test_rows": len(test([h]))}
                continue
            # fit_and_eval fits on the training rows, picks the threshold there, and resamples
            # the cell's own test rows with that threshold fixed. Its 2,000 iterations are the
            # ones the published cross-corpus cells use, so a cell here is comparable to them.
            result = fit_and_eval(train, held, EXCLUDE)
            cells[name] = result
            t = result["test"]
            print("%-46s n=%5d/%4d thr=%4.1f P=%.3f R=%.3f F1=%.3f AUC=%.3f  %.1fs"
                  % (name, result["train_rows"], result["test_rows"], result["threshold"],
                     t["precision"], t["recall"], t["f1"], result["test_auc"],
                     time.time() - started), flush=True)
            if args.cells and len(cells) >= args.cells:
                break
        if args.cells and len(cells) >= args.cells:
            break

    # The model side, held apart from the ham side: each phishing source scored by a fit that
    # never saw it, against the pooled ham test rows. A source that fails here fails wherever the
    # ham comes from, which is the difference between a feature problem and a pairing problem.
    leave_out: dict[str, dict] = {}
    for p in PHISHING:
        train = dev([s for s in PHISHING if s != p] + HAM)
        held = test([p]) + test(HAM)
        if not train or not test([p]) or not test(HAM):
            leave_out[p] = {"cannot_decide": "no dev rows to train on or no test rows to score",
                            "train_rows": len(train), "test_rows": len(held)}
            continue
        leave_out[p] = fit_and_eval(train, held, EXCLUDE)
        t = leave_out[p]["test"]
        print("%-46s n=%5d/%4d thr=%4.1f P=%.3f R=%.3f F1=%.3f AUC=%.3f"
              % ("leave-out " + p, leave_out[p]["train_rows"], leave_out[p]["test_rows"],
                 leave_out[p]["threshold"], t["precision"], t["recall"], t["f1"],
                 leave_out[p]["test_auc"]), flush=True)

    payload = {
        "what": "per-corpus transfer: each phishing source held out against each ham source, "
                "trained on the dev rows of every other corpus, tested on the test rows of the "
                "two held out. The threshold is the training fit's own and is never retuned.",
        "why": "the published cross-corpus cells pool five Nazario sources into one, and the "
               "per-source recall inside that pool runs 0.500 to 0.925: an aggregate that hides "
               "its own variance invites no fix.",
        "phishing_sources": PHISHING,
        "ham_sources": HAM,
        "excluded_codes": sorted(EXCLUDE),
        "split": "train on dev, test on test; the split is the one the corpus manifests carry",
        "threshold_policy": "fitted on the training rows, held for every cell, never retuned "
                            "inside a cell or to improve an aggregate",
        "bootstrap": {"iterations": 2000, "seed": 20261228,
                      "note": "scripts/cross_corpus.py resamples each cell's test rows with the "
                              "threshold fixed at the training fit's cutoff"},
        "source_rows": counts,
        "cells": cells,
        # The means the page quotes, computed here so the check can reconcile them against the
        # cells in a checkout that has no cache. A number the page states has to be derivable from
        # the record that carries it, or it is a sentence nothing verifies.
        "ham_source_means": _means(cells, 1),
        "phishing_source_means": _means(cells, 0),
        "leave_one_source_out": leave_out,
        "what_it_does_not_cover": "the ham sources carry no phishing and the phishing sources "
                                  "carry no ham, so a cell is always a pair; a source held out on "
                                  "its own has no negatives to score against, which is why the "
                                  "leave-one-source-out rows pool the ham side. The 45-message "
                                  "nazario_2005 cell cannot resolve and its interval says so.",
    }
    with open(args.out, "w", encoding="utf-8") as fh:
        json.dump(payload, fh, indent=1)
    print("wrote %s (%d cells, %.1fs)" % (os.path.relpath(args.out, ROOT), len(cells),
                                          time.time() - started))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
