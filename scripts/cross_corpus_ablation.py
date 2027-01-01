#!/usr/bin/env python3
"""Why the cross-corpus AUC is 0.66 the hard way round: three hypotheses, all wrong.

The page states two cross-corpus AUCs - 0.864 one way and 0.659 the other - and calls the
second one the direction that loses its ranking. The obvious explanations are that the lexical
codes are corpus-specific, that the 0-100 mapping is throwing away ordering, or that a handful
of codes carry a corpus artefact. This measures all three, because each is a plausible story
that would otherwise be acted on without being checked.

    python3 scripts/cross_corpus_ablation.py

What it found, on the committed score cache: removing the lexical codes makes both directions
worse, removing the codes whose prevalence differs most between the corpora makes both worse,
and the 0-100 mapping costs almost nothing against the raw logits. So the weakness is not a
leaky feature set and not the score scale - it is how the fitted weights transfer, which is a
different problem from the one these three tests were aimed at.
"""

from __future__ import annotations

import os
import sys

import numpy as np

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

import scripts.cross_corpus as cc  # noqa: E402
from scripts.fit_weights import build_matrix, fit_logistic, _auc  # noqa: E402
from phishscope.scoring import score_from_logit  # noqa: E402

BASE_EXCLUDE = {"no_auth_headers", "spf_absent", "dkim_unsigned", "dmarc_none", "spf_none",
                "html_only", "empty_body", "iframe", "link_flood", "subject_exclaim",
                "many_link_domains", "null_return_path", "suspicious_vocabulary"}
LEXICAL = {"brand_from_freemail", "brand_in_body_offdomain", "credential_request",
           "display_name_brand_spoof", "reward_language", "subject_brand", "subject_caps",
           "subject_exclaim", "urgency_language"}


def splits(rows):
    pot = [r for r in rows if r["source"] == "phishing_pot"]
    naz = [r for r in rows if r["source"].startswith("nazario")]
    ham = [r for r in rows if r["source"].startswith("spamassassin")]
    return {
        "pot_train": [r for r in pot if r["split"] == "dev"] + [r for r in ham if r["split"] == "dev"],
        "pot_test": [r for r in pot if r["split"] == "test"] + [r for r in ham if r["split"] == "test"],
        "naz_train": [r for r in naz if r["split"] == "dev"] + [r for r in ham if r["split"] == "dev"],
        "naz_test": [r for r in naz if r["split"] == "test"] + [r for r in ham if r["split"] == "test"],
    }


def fit_and_auc(train, test, exclude):
    counts = {}
    for row in train:
        for code in (row.get("features") or {}):
            counts[code] = counts.get(code, 0) + 1
    vocab = sorted(c for c, n in counts.items() if n >= 20 and c not in exclude)
    X = build_matrix(train, vocab)
    y = np.array([1.0 if r["label"] == "phishing" else 0.0 for r in train])
    w = fit_logistic(X, y)
    Xt = build_matrix(test, vocab)
    yt = np.array([1.0 if r["label"] == "phishing" else 0.0 for r in test])
    logits = Xt @ w
    mapped = np.array([score_from_logit(float(z)) for z in logits])
    return _auc(logits, yt), _auc(mapped, yt), len(set(np.round(mapped, 0))), len(yt)


def prevalence(rows):
    n = len(rows) or 1
    out = {}
    for row in rows:
        for code in (row.get("features") or {}):
            out[code] = out.get(code, 0) + 1
    return {code: count / n for code, count in out.items()}


def main() -> int:
    rows = cc.load("eval/results/scores.jsonl")
    s = splits(rows)
    print("cross-corpus ablations on %d cached rows; threshold-free, ranking only (AUC)" % len(rows))
    print()
    print("1. are the lexical codes the problem?")
    for label, exclude in (("baseline exclusions", BASE_EXCLUDE),
                           ("plus the 9 lexical codes", BASE_EXCLUDE | LEXICAL)):
        a = fit_and_auc(s["pot_train"], s["naz_test"], exclude)
        b = fit_and_auc(s["naz_train"], s["pot_test"], exclude)
        print("   %-24s pot->naz %.3f   naz->pot %.3f" % (label, a[0], b[0]))
    print()
    print("2. does the 0-100 mapping throw away ordering?")
    a = fit_and_auc(s["pot_train"], s["naz_test"], BASE_EXCLUDE)
    b = fit_and_auc(s["naz_train"], s["pot_test"], BASE_EXCLUDE)
    print("   pot->naz  raw logits %.3f  mapped %.3f  (%d distinct scores of %d)"
          % (a[0], a[1], a[2], a[3]))
    print("   naz->pot  raw logits %.3f  mapped %.3f  (%d distinct scores of %d)"
          % (b[0], b[1], b[2], b[3]))
    print()
    print("3. do the codes whose prevalence differs most between corpora carry the artefact?")
    pp, pn = prevalence(s["pot_train"]), prevalence(s["naz_train"])
    diff = sorted(((abs(pp.get(c, 0) - pn.get(c, 0)), c) for c in set(pp) | set(pn)), reverse=True)
    for k in (0, 3, 5, 8):
        drop = {c for _, c in diff[:k]}
        a = fit_and_auc(s["pot_train"], s["naz_test"], BASE_EXCLUDE | drop)
        b = fit_and_auc(s["naz_train"], s["pot_test"], BASE_EXCLUDE | drop)
        print("   excluding the %d most corpus-specific  pot->naz %.3f   naz->pot %.3f  (%s)"
              % (k, a[0], b[0], ", ".join(sorted(drop)) or "none"))
    print()
    print("All three make it worse or leave it unchanged: the ranking weakness is not a leaky")
    print("feature set and not the score scale, so it lives in how the fitted weights transfer.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
