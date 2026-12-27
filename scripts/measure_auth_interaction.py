"""Is "authenticated, but the identity does not match" a real signal?

The fit gave ``dmarc_pass`` a negative weight, and with a contribution of
``weight * points`` on a -14-point code that turned authentication into evidence
of phishing. Locking the sign removes the inversion, and the cross-corpus result
fell with it (phishing_pot -> Nazario F1 0.613 -> 0.386), which says the fit was
leaning on that coefficient. Two readings are possible: the coefficient was noise,
or it was standing in for something real - mail that authenticates and is still
phishing, because a lookalike domain signs its own mail.

This measures the second reading directly, on the scored corpus. It builds the
interaction the fit could not express - authenticated AND an identity mismatch -
and counts it, by corpus and by label. A signal that only exists inside one corpus
is the artefact; one that holds in both is a feature worth adding.

    python3 scripts/measure_auth_interaction.py
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from collections import Counter

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

# "this message authenticated": dmarc_pass is the code the receiver recorded for
# an aligned pass, and it is the code whose sign was inverted
AUTHENTICATED = {"dmarc_pass"}

# "and the identity does not match what it claims": any of these
MISMATCH = {
    "brand_in_body_offdomain", "display_name_brand_spoof", "display_name_email_mismatch",
    "reply_to_mismatch", "return_path_mismatch", "links_off_sender_domain",
    "form_posts_offsite", "fake_reply", "subject_brand", "brand_from_freemail",
    "null_return_path",
}


def load(path: str) -> list[dict]:
    rows = []
    with open(path, encoding="utf-8") as fh:
        for line in fh:
            row = json.loads(line)
            if row.get("verdict") == "error":
                continue
            rows.append(row)
    return rows


def cell(rows: list[dict]) -> Counter:
    out: Counter = Counter()
    for row in rows:
        codes = set(row.get("features") or {})
        auth = bool(codes & AUTHENTICATED)
        mismatch = bool(codes & MISMATCH)
        label = row["label"]
        out[f"{'auth' if auth else 'noauth'}_{'mismatch' if mismatch else 'clean'}_{label}"] += 1
    return out


def block(rows: list[dict]) -> dict:
    counts = cell(rows)

    def get(auth: str, mismatch: str, label: str) -> int:
        return counts.get(f"{auth}_{mismatch}_{label}", 0)

    phish_auth_mismatch = get("auth", "mismatch", "phishing")
    ham_auth_mismatch = get("auth", "mismatch", "ham")
    phish_auth_clean = get("auth", "clean", "phishing")
    ham_auth_clean = get("auth", "clean", "ham")
    phish_noauth_mismatch = get("noauth", "mismatch", "phishing")
    ham_noauth_mismatch = get("noauth", "mismatch", "ham")
    phish_noauth_clean = get("noauth", "clean", "phishing")
    ham_noauth_clean = get("noauth", "clean", "ham")
    total_phish = phish_auth_mismatch + phish_auth_clean + phish_noauth_mismatch + phish_noauth_clean
    total_ham = ham_auth_mismatch + ham_auth_clean + ham_noauth_mismatch + ham_noauth_clean

    def rate(part: int, whole: int) -> float:
        return round(part / whole, 4) if whole else 0.0

    tp, fp = phish_auth_mismatch, ham_auth_mismatch
    fn = total_phish - tp
    tn = total_ham - fp
    precision = tp / (tp + fp) if tp + fp else 0.0
    recall = tp / (tp + fn) if tp + fn else 0.0
    tpr = tp / (tp + fn) if tp + fn else 0.0
    tnr = tn / (tn + fp) if tn + fp else 0.0
    return {
        "phishing": total_phish, "ham": total_ham,
        "auth_and_mismatch": {
            "phishing": phish_auth_mismatch, "ham": ham_auth_mismatch,
            "phishing_share_of_all_phishing": rate(phish_auth_mismatch, total_phish),
            "phishing_rate_inside_the_cell": rate(phish_auth_mismatch, phish_auth_mismatch + ham_auth_mismatch),
        },
        "auth_and_clean": {
            "phishing": phish_auth_clean, "ham": ham_auth_clean,
            "phishing_rate_inside_the_cell": rate(phish_auth_clean, phish_auth_clean + ham_auth_clean),
        },
        "noauth_and_mismatch": {
            "phishing": phish_noauth_mismatch, "ham": ham_noauth_mismatch,
            "phishing_rate_inside_the_cell": rate(phish_noauth_mismatch, phish_noauth_mismatch + ham_noauth_mismatch),
        },
        "noauth_and_clean": {
            "phishing": phish_noauth_clean, "ham": ham_noauth_clean,
            "phishing_rate_inside_the_cell": rate(phish_noauth_clean, phish_noauth_clean + ham_noauth_clean),
        },
        "as_a_binary_detector": {
            "tp": tp, "fp": fp, "fn": fn, "tn": tn,
            "precision": round(precision, 4), "recall": round(recall, 4),
            "balanced_accuracy": round((tpr + tnr) / 2, 4),
        },
    }


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--scores", default="eval/results/scores.jsonl")
    parser.add_argument("--out", default="eval/results/auth_interaction.json")
    args = parser.parse_args()
    rows = load(os.path.join(ROOT, args.scores))
    by_source = {}
    for source in sorted({row["source"] for row in rows}):
        subset = [row for row in rows if row["source"] == source]
        by_source[source] = block(subset)
    payload = {
        "scores": args.scores,
        "authenticated_code": sorted(AUTHENTICATED),
        "mismatch_codes": sorted(MISMATCH),
        "all_rows": block(rows),
        "by_source": by_source,
        "note": (
            "A cell's phishing rate is the share of messages in that cell labelled phishing. "
            "The binary-detector block treats 'authenticated and mismatched' as a verdict on the "
            "labelled rows, which is a property of the interaction, not of the shipped model."
        ),
    }
    with open(os.path.join(ROOT, args.out), "w", encoding="utf-8") as fh:
        json.dump(payload, fh, indent=2, sort_keys=True)
        fh.write("\n")
    a = payload["all_rows"]
    print(f"all rows: {a['phishing']} phishing, {a['ham']} ham")
    for name in ("auth_and_mismatch", "auth_and_clean", "noauth_and_mismatch", "noauth_and_clean"):
        c = a[name]
        print(f"  {name:<20} phishing {c['phishing']:>6}  ham {c['ham']:>5}  "
              f"phishing rate {c['phishing_rate_inside_the_cell']:.3f}")
    print("  as a detector:", a["as_a_binary_detector"])
    for source in ("phishing_pot", "nazario_0", "nazario_3", "modern_ham", "spamassassin_hard_ham"):
        if source in by_source:
            c = by_source[source]
            print(f"  [{source}] auth&mismatch phish {c['auth_and_mismatch']['phishing']} "
                  f"ham {c['auth_and_mismatch']['ham']} | rate "
                  f"{c['auth_and_mismatch']['phishing_rate_inside_the_cell']:.3f} | "
                  f"auth&clean rate {c['auth_and_clean']['phishing_rate_inside_the_cell']:.3f}")
    print(f"wrote {args.out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
