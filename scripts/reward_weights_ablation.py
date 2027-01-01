#!/usr/bin/env python3
"""What each reward-vocabulary policy costs, in the units the decision was made in.

"congratulations", "prize", "million dollars" and "usd" are ordinary words. The lottery vocabulary
is not. Treating the four as full-weight reward framing flagged twelve benign held-out messages;
treating them as a mention catches fewer phish. Neither direction is free, so this script runs
every policy on the same corpus, at the same cutoff, with the same fitter, and prints the cost of
each one beside the other:

    always           full weight, the same as the lottery vocabulary (what ships)
    link             1 point when the message carries links, full weight when it carries none
    link_and_content 1 point only when links and a credential, urgency, threat or generic greeting
                     also fire; full weight otherwise

The shipped value is ``phishscope.content.REWARD_WEAK_POLICY``. This script sets it per policy and
restores it, so the table cannot drift from what ships, and it exits non-zero if the constant and
the recorded table disagree about which policy ships.

Measured on 2027-01-02, 5,112 held-out messages, cutoff 51, pooled recall floor 0.918 named before
the run:

    policy             ham FP of 1,475   pooled recall   linkless recall   modern recall
    always             12               0.9182          0.9578            0.9514
    link                6               0.9192          0.9578            0.9514
    link_and_content   11               0.9179          0.9578            0.9514

"link" has the best numbers and was still rejected: it stops flagging the canary message for this
code, a held-out Nazario phish whose only tell is "congratulations, you have won a prize" plus a
link. "link_and_content" gives back five of those six false positives and costs the recall floor.
"always" ships because it is the only policy that costs neither.

Rows here are re-scored with ``evaluate.apply_model``, which does not apply the scoring ceiling that
``report_eval.py`` applies, so every policy is comparable to the others but the anchor row differs
from the shipped figure by a few ten-thousandths. The anchor row is printed so the gap is visible
rather than argued about.

    python3 scripts/reward_weights_ablation.py            # print the table
    python3 scripts/reward_weights_ablation.py --write    # also write eval/results/reward_policy_ablation.json
"""

from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
sys.path.insert(0, os.path.join(ROOT, "scripts"))

from phishscope import content  # noqa: E402
from phishscope.evaluate import apply_model, modern_slice, prf  # noqa: E402

import score_pack  # noqa: E402

OUT = os.path.join(ROOT, "eval", "results", "reward_policy_ablation.json")
POLICIES = ("always", "link", "link_and_content")
SHIPPED = "always"
CUTOFF = 51
RECALL_FLOOR = 0.918


def corpus_rows(policy: str, pack: str) -> list[dict]:
    """Every scored row, with the engine under one reward policy."""
    content.REWARD_WEAK_POLICY = policy
    rows = []
    with open(os.path.join(pack, "summary.json"), encoding="utf-8") as fh:
        summary = json.load(fh)
    for name in [n for n in summary if not summary[n].get("missing")]:
        index_path = os.path.join(pack, "%s.index.json" % name)
        if not os.path.exists(index_path):
            continue
        with open(index_path, encoding="utf-8") as fh:
            index = json.load(fh)
        for record, raw in score_pack.iter_pack(os.path.join(pack, "%s.pack" % name), index):
            rows.append(score_pack.score_row(record, raw))
    return rows


def fit(rows: list[dict], workdir: str, policy: str) -> dict:
    """Fit the weights for one policy with the real fitter, so the ablation cannot drift from it."""
    cache = os.path.join(workdir, "%s.jsonl" % policy)
    with open(cache, "w", encoding="utf-8") as fh:
        for row in rows:
            fh.write(json.dumps(row) + "\n")
    out = os.path.join(workdir, "%s-weights.json" % policy)
    result = subprocess.run([sys.executable, os.path.join("scripts", "fit_weights.py"),
                             "--scores", cache, "--out", out], cwd=ROOT,
                            capture_output=True, text=True)
    if result.returncode != 0:
        raise SystemExit("fit_weights failed for policy %r:\n%s" % (policy, result.stderr[-2000:]))
    with open(out, encoding="utf-8") as fh:
        return json.load(fh)


def measure(rows: list[dict], model: dict) -> dict:
    """The numbers the decision was made in: false positives, pooled recall, and both slices."""
    scored = apply_model(rows, model)
    test = [r for r in scored if r["split"] == "test"]
    ham = [r for r in test if r["label"] == "ham"]
    phish = [r for r in test if r["label"] == "phishing"]
    tp = sum(1 for r in phish if r["score"] >= CUTOFF)
    fp = sum(1 for r in ham if r["score"] >= CUTOFF)
    precision, recall, f1 = prf(tp, fp, len(phish) - tp)
    linkless = [r for r in phish if (r.get("n_urls") or 0) == 0]
    modern = [r for r in modern_slice(test) if r["label"] == "phishing"]
    return {
        "ham_flagged": fp,
        "ham_n": len(ham),
        "ham_rate": round(fp / len(ham), 4) if ham else None,
        "recall": round(recall, 4),
        "precision": round(precision, 4),
        "f1": round(f1, 4),
        "linkless_recall": round(sum(1 for r in linkless if r["score"] >= CUTOFF) / len(linkless), 4)
        if linkless else None,
        "linkless_n": len(linkless),
        "modern_recall": round(sum(1 for r in modern if r["score"] >= CUTOFF) / len(modern), 4)
        if modern else None,
        "modern_n": len(modern),
    }


def anchor(rows: list[dict]) -> dict:
    """The engine's own verdicts, the way report_eval reads them, for the shipped policy."""
    test = [r for r in rows if r["split"] == "test"]
    ham = [r for r in test if r["label"] == "ham"]
    phish = [r for r in test if r["label"] == "phishing"]
    tp = sum(1 for r in phish if r["score"] >= CUTOFF)
    fp = sum(1 for r in ham if r["score"] >= CUTOFF)
    precision, recall, f1 = prf(tp, fp, len(phish) - tp)
    return {"ham_flagged": fp, "ham_n": len(ham), "recall": round(recall, 4)}


def main(argv=None) -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--pack", default="data/pack")
    parser.add_argument("--write", action="store_true")
    # Scoring the corpus three times takes about five minutes, longer than some wrappers allow, so
    # one policy can be measured per run and merged into the same file.
    parser.add_argument("--policy", action="append", choices=POLICIES,
                        help="measure only this policy (repeatable); the file is merged, not replaced")
    args = parser.parse_args(argv)

    saved = content.REWARD_WEAK_POLICY
    wanted = tuple(args.policy) if args.policy else POLICIES
    results = {}
    anchor_row = None
    try:
        with tempfile.TemporaryDirectory() as workdir:
            for policy in wanted:
                rows = corpus_rows(policy, args.pack)
                if policy == SHIPPED:
                    anchor_row = anchor(rows)
                results[policy] = measure(rows, fit(rows, workdir, policy))
    finally:
        content.REWARD_WEAK_POLICY = saved

    print("policy             ham FP       pooled recall   linkless recall   modern recall")
    for policy in wanted:
        r = results[policy]
        print("%-18s %2d of %-5d   %.4f          %.4f            %.4f%s"
              % (policy, r["ham_flagged"], r["ham_n"], r["recall"],
                 r["linkless_recall"], r["modern_recall"],
                 "   <- ships" if policy == SHIPPED else ""))
    if anchor_row is None and os.path.exists(OUT):
        try:
            with open(OUT, encoding="utf-8") as fh:
                anchor_row = json.load(fh).get("anchor_shipped_policy")
        except (ValueError, OSError):
            anchor_row = None
    if anchor_row is None:
        print("\nanchor: not measured in this run (it belongs to the shipped policy); "
              "run --policy always to record it")
        anchor_row = {}
    print("\nanchor (the engine's own verdicts at the shipped policy, as report_eval reads them):")
    if anchor_row:
        print("  %d of %d ham, recall %.4f on phishing (this table has no spam class, so its "
              "precision and F1 are not the page's)"
              % (anchor_row["ham_flagged"], anchor_row["ham_n"], anchor_row["recall"]))
    print("  the ablation rows are re-scored with apply_model, which does not apply the scoring "
          "ceiling, so the shipped policy's row sits a few ten-thousandths from this anchor")
    print("\nrecall floor named before the run: %.3f. Policies below it do not ship whatever else "
          "they buy." % RECALL_FLOOR)
    for policy in wanted:
        r = results[policy]
        verdict = "clears the floor" if r["recall"] >= RECALL_FLOOR else "MISSES the floor"
        print("  %-18s %s (recall %.4f)" % (policy, verdict, r["recall"]))

    if os.path.exists(OUT):
        try:
            with open(OUT, encoding="utf-8") as fh:
                previous = json.load(fh)
            merged = previous.get("policies") or {}
            merged.update(results)
            results = merged
            anchor_row = anchor_row or previous.get("anchor_shipped_policy")
        except (ValueError, OSError):
            pass
    payload = {
        "cutoff": CUTOFF,
        "recall_floor": RECALL_FLOOR,
        "shipped": SHIPPED,
        "policies": results,
        "anchor_shipped_policy": anchor_row,
        "note": "rows re-scored with evaluate.apply_model, which does not apply scoring "
                "ceilings; the anchor row is the engine's own verdicts for comparison",
    }
    if args.write:
        os.makedirs(os.path.dirname(OUT), exist_ok=True)
        with open(OUT, "w", encoding="utf-8") as fh:
            json.dump(payload, fh, indent=1, sort_keys=True)
            fh.write("\n")
        print("\nwrote %s" % os.path.relpath(OUT, ROOT))

    # The constant and the recorded table have to agree, or the table describes a policy that is
    # not the one shipping. This is the whole point of keeping the shipped value in the engine.
    if payload["shipped"] != content.REWARD_WEAK_POLICY:
        print("\nMISMATCH: the table records %r as shipped and phishscope.content.REWARD_WEAK_POLICY "
              "is %r" % (payload["shipped"], content.REWARD_WEAK_POLICY), file=sys.stderr)
        return 2
    print("shipped policy: %r, and the table records the same" % content.REWARD_WEAK_POLICY)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
