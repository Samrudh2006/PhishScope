"""What evidence do the messages the engine calls malicious actually carry?

docs/EXTERNAL.md makes a claim that needs its own measurement: that the CEAS ham
the engine escalates is escalated on link evidence, while advance-fee fraud is
escalated on language evidence. That claim is a share of finding codes within
each escalated subset, so it cannot be read off the per-set finding counts in
``eval/results/external_messages.json`` (those count the whole set, not the
flagged part).

This scores the same corpora through the shipped engine with the shipped weights
and thresholds, keeps the findings of every message that reaches the malicious
line, and reports the share of those messages carrying each code, plus the share
carrying any link at all.

    python3 scripts/measure_escalated_evidence.py --ceas /tmp/ps-ext/ceas.csv \
        --nigerian /tmp/ps-ext/ng.csv --out eval/results/escalated_evidence.json

Nothing here changes the engine, a weight or a threshold.
"""

from __future__ import annotations

import argparse
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from scripts.external_messages import (  # noqa: E402
    MALICIOUS,
    SUSPICIOUS,
    build_message,
    read_rows,
    sha256_file,
)

from phishscope.analyzer import analyze_bytes  # noqa: E402
from phishscope.scoring import VERDICT_MALICIOUS  # noqa: E402

# The constants that apply only when no model loads. Reported beside the model's
# line so the page can show both without a second pass over the corpora.
CONSTANT_LINE = float(VERDICT_MALICIOUS)

CODES = [
    "risky_url",
    "high_risk_link",
    "suspicious_vocabulary",
    "reward_language",
    "urgency_language",
    "generic_greeting",
    "subject_caps",
    "credential_request",
    "fake_reply",
]
LINK_CODES = {"risky_url", "high_risk_link", "ip_literal_url", "punycode_url",
              "shortener", "free_hosting", "brand_in_path", "suspicious_tld"}


def share(rows: list[dict], label: str) -> dict:
    escalated = 0
    at_constant = 0
    scored = 0
    carries: dict[str, int] = {code: 0 for code in CODES}
    any_link = 0
    no_link = 0
    errors = 0
    for row in rows:
        try:
            analysis = analyze_bytes(build_message(row), source=label)
        except Exception:  # noqa: BLE001 - a crash is a result, not a stop
            errors += 1
            continue
        scored += 1
        if analysis.score >= CONSTANT_LINE:
            at_constant += 1
        if analysis.score < MALICIOUS:
            continue
        escalated += 1
        codes = {f.code for f in analysis.findings if f.points > 0}
        for code in CODES:
            if code in codes:
                carries[code] += 1
        if codes & LINK_CODES:
            any_link += 1
        else:
            no_link += 1
    constant_row = {
        "line": CONSTANT_LINE,
        "count": at_constant,
        "share": round(at_constant / scored, 4) if scored else None,
    }
    if not escalated:
        return {"label": label, "escalated": 0, "errors": errors,
                "at_no_model_constant": constant_row}
    return {
        "label": label,
        "escalated": escalated,
        "errors": errors,
        "at_no_model_constant": constant_row,
        "shares": {code: round(carries[code] / escalated, 4) for code in CODES},
        "any_link_share": round(any_link / escalated, 4),
        "no_link_share": round(no_link / escalated, 4),
    }


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--ceas", required=True)
    parser.add_argument("--nigerian", required=True)
    parser.add_argument("--out", required=True)
    args = parser.parse_args()

    ceas = read_rows(args.ceas)
    ham = [r for r in ceas if str(r.get("label")).strip() == "0"]
    spam = [r for r in ceas if str(r.get("label")).strip() == "1"]
    nigerian = read_rows(args.nigerian)
    print(f"CEAS ham {len(ham)}, spam {len(spam)}, Nigerian {len(nigerian)}; "
          f"malicious line {MALICIOUS}, suspicious line {SUSPICIOUS}")

    result = {
        "generated_by": "scripts/measure_escalated_evidence.py",
        "thresholds": {"malicious": MALICIOUS, "suspicious": SUSPICIOUS,
                       "source": "phishscope/weights.json"},
        "inputs": {
            "ceas": {"sha256": sha256_file(args.ceas)[:16], "rows": len(ceas)},
            "nigerian": {"sha256": sha256_file(args.nigerian)[:16], "rows": len(nigerian)},
        },
        "sets": {},
    }
    for rows, label in ((ham, "ceas_ham"), (spam, "ceas_spam"), (nigerian, "nigerian_fraud")):
        measured = share(rows, label)
        result["sets"][label] = measured
        if measured["escalated"]:
            print(f"  {label}: at {CONSTANT_LINE} "
                  f"{measured['at_no_model_constant']['count']} "
                  f"({measured['at_no_model_constant']['share']:.2%}); "
                  f"escalated {measured['escalated']}, "
                  f"any-link {measured['any_link_share']:.1%}, "
                  f"no-link {measured['no_link_share']:.1%}, "
                  f"risky_url {measured['shares']['risky_url']:.1%}, "
                  f"suspicious_vocabulary {measured['shares']['suspicious_vocabulary']:.1%}")

    with open(args.out, "w", encoding="utf-8") as fh:
        json.dump(result, fh, indent=2, sort_keys=True)
        fh.write("\n")
    print(f"wrote {args.out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
