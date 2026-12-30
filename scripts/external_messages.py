"""Message-level external check on a corpus this project did not assemble.

The README's message figures come from a corpus built here. The URL check in
``scripts/external_urls.py`` tests only the link scorer, because a feed of URLs
carries no headers. This script closes that gap with a public corpus of whole
messages from outside this project: CEAS 2008 (ham and bulk spam from a live
challenge server) and the Nigerian Fraud / 419 corpus.

What it measures, and what it cannot:

* The corpus supplies sender, receiver, date, subject, body and label. It does
  **not** supply MIME parts, ``Received`` chains, ``Authentication-Results``,
  DKIM signatures or attachments, so the message is rebuilt as a single-part
  ``text/plain`` message with those four headers. Every header-authentication
  finding (SPF, DKIM, DMARC, alignment, return-path) is therefore absent by
  construction and scores zero. The result is a floor: it measures the body,
  link and identity evidence only, and a real message with the same content
  would score at least this much.
* Both corpora predate 2016, so the engine's era rule scores plain ``http://``
  links as low-risk for them. That is the engine's own rule applied as written,
  not an adjustment made here.

Nothing in this script changes the engine, a weight or a threshold. It scores
whatever is committed and prints what comes out.

    python3 scripts/external_messages.py --ceas /tmp/ps-ext/ceas.csv \
        --nigerian /tmp/ps-ext/ng.csv --out eval/results/external_messages.json
"""

from __future__ import annotations

import argparse
import csv
import hashlib
import json
import os
import random
import statistics
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from phishscope.analyzer import analyze_bytes
from phishscope.scoring import VERDICT_MALICIOUS, VERDICT_SUSPICIOUS, load_model

# The engine ships a fitted model whose thresholds are not the module constants:
# weights.json sets a half-point line for each (49.5 malicious, 39.5 suspicious in
# the current model), and 70/40 apply only when no model loads. Measuring at the constants reported a rate the tool
# never actually produces, so the model's thresholds win when there is one.
_MODEL = load_model()
THRESHOLDS = dict(_MODEL.get("thresholds", {})) if _MODEL else {}
MALICIOUS = float(THRESHOLDS.get("malicious", VERDICT_MALICIOUS))
SUSPICIOUS = float(THRESHOLDS.get("suspicious", VERDICT_SUSPICIOUS))

csv.field_size_limit(1 << 30)

SEED = 20261224


def sha256_file(path: str) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest()


def read_rows(path: str) -> list[dict]:
    with open(path, newline="", encoding="utf-8", errors="replace") as fh:
        return [row for row in csv.DictReader(fh)]


def build_message(row: dict) -> bytes:
    """Rebuild a single-part text/plain message from the corpus columns.

    CRLF line endings and a blank line before the body, so the parser sees the
    same header/body split it would see in a real file.
    """
    headers = [
        ("From", row.get("sender") or ""),
        ("To", row.get("receiver") or ""),
        ("Date", row.get("date") or ""),
        ("Subject", row.get("subject") or ""),
        ("MIME-Version", "1.0"),
        ("Content-Type", 'text/plain; charset="utf-8"'),
    ]
    head = "".join(f"{name}: {value}\r\n" for name, value in headers if value is not None)
    body = (row.get("body") or "").replace("\r\n", "\n").replace("\n", "\r\n")
    return (head + "\r\n" + body).encode("utf-8", "replace")


def measure(rows: list[dict], limit: int, label: str, seed: int) -> dict:
    if limit and limit < len(rows):
        rng = random.Random(seed)
        picked = sorted(rng.sample(range(len(rows)), limit))
        rows = [rows[i] for i in picked]
    scores: list[int] = []
    corrected: list[int] = []
    errors = 0
    reasons: dict[str, int] = {}
    examples: list[tuple[int, str, list[str]]] = []
    for row in rows:
        try:
            analysis = analyze_bytes(build_message(row), source=label)
        except Exception as exc:  # noqa: BLE001 - a crash is a result, not a stop
            errors += 1
            if errors <= 3:
                print(f"  error on {label} row: {type(exc).__name__}: {exc}", file=sys.stderr)
            continue
        scores.append(analysis.score)
        # The rebuilt message has no In-Reply-To or References header, so a
        # genuine reply is indistinguishable from a forged one and fake_reply
        # fires on any "Re:" subject. Subtract exactly that code to show what
        # the corpus says once the artefact is taken out. Nothing else moves.
        artifact = sum(f.points for f in analysis.findings if f.code == "fake_reply")
        corrected.append(max(0, analysis.score - artifact))
        codes = []
        for finding in analysis.findings:
            if finding.points > 0:
                reasons[finding.code] = reasons.get(finding.code, 0) + 1
                codes.append(f"{finding.code}({finding.points})")
        examples.append((analysis.score, (row.get("subject") or "")[:90], codes[:4]))
    if not scores:
        return {"label": label, "messages": 0, "errors": errors}
    malicious = sum(1 for s in scores if s >= MALICIOUS)
    suspicious = sum(1 for s in scores if s >= SUSPICIOUS)
    malicious_c = sum(1 for s in corrected if s >= MALICIOUS)
    suspicious_c = sum(1 for s in corrected if s >= SUSPICIOUS)
    top = sorted(reasons.items(), key=lambda kv: (-kv[1], kv[0]))[:8]
    highest = sorted(examples, key=lambda e: -e[0])[:3]
    return {
        "label": label,
        "messages": len(scores),
        "errors": errors,
        "scored_malicious": malicious,
        "rate_malicious": round(malicious / len(scores), 4),
        "scored_suspicious_or_worse": suspicious,
        "rate_suspicious": round(suspicious / len(scores), 4),
        "median_score": statistics.median(scores),
        "without_fake_reply": {
            "note": "score minus the fake_reply points, which the headerless "
                    "rebuild provokes on any Re: subject",
            "rate_malicious": round(malicious_c / len(scores), 4),
            "rate_suspicious": round(suspicious_c / len(scores), 4),
            "median_score": statistics.median(corrected),
        },
        "highest_scoring": [{"score": s, "subject": subj, "codes": codes} for s, subj, codes in highest],
        "mean_score": round(statistics.fmean(scores), 2),
        "max_score": max(scores),
        "top_positive_findings": top,
    }


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--ceas", help="CEAS 2008 CSV (sender,receiver,date,subject,body,label,urls)")
    parser.add_argument("--nigerian", help="Nigerian Fraud CSV (sender,receiver,date,subject,body,urls,label)")
    parser.add_argument("--ham", type=int, default=0,
                        help="CEAS ham messages to score (0 = all, the default: a sample must be asked for)")
    parser.add_argument("--spam", type=int, default=0,
                        help="CEAS bulk-spam messages to score (0 = all, the default)")
    parser.add_argument("--seed", type=int, default=SEED)
    parser.add_argument("--out", help="write the result as JSON here")
    args = parser.parse_args()

    result: dict = {
        "generated_by": "scripts/external_messages.py",
        "seed": args.seed,
        "cutoffs": {"malicious": MALICIOUS, "suspicious": SUSPICIOUS,
                    "source": "phishscope/weights.json" if _MODEL else "module constants"},
        "cutoffs_at_constants": {"malicious": VERDICT_MALICIOUS, "suspicious": VERDICT_SUSPICIOUS},
        "note": (
            "Messages are rebuilt from corpus columns as single-part text/plain, so no "
            "authentication header exists and every auth finding scores zero. This is a "
            "floor on the score, not the score a real message would get."
        ),
        "sets": {},
    }

    if args.ceas:
        rows = read_rows(args.ceas)
        ham = [r for r in rows if str(r.get("label")).strip() == "0"]
        spam = [r for r in rows if str(r.get("label")).strip() == "1"]
        print(f"CEAS 2008: {len(rows)} rows ({len(ham)} ham, {len(spam)} spam), "
              f"sha256 {sha256_file(args.ceas)[:16]}")
        result["sets"]["ceas_ham"] = measure(ham, args.ham, "ceas_ham", args.seed)
        result["sets"]["ceas_ham"]["corpus"] = "CEAS 2008, label 0"
        result["sets"]["ceas_spam"] = measure(spam, args.spam, "ceas_spam", args.seed)
        result["sets"]["ceas_spam"]["corpus"] = "CEAS 2008, label 1"
        result["ceas_source"] = {"rows": len(rows), "sha256": sha256_file(args.ceas)}

    if args.nigerian:
        rows = read_rows(args.nigerian)
        print(f"Nigerian Fraud: {len(rows)} rows, sha256 {sha256_file(args.nigerian)[:16]}")
        result["sets"]["nigerian_fraud"] = measure(rows, 0, "nigerian_fraud", args.seed)
        result["sets"]["nigerian_fraud"]["corpus"] = "Nigerian Fraud / 419 corpus"
        result["nigerian_source"] = {"rows": len(rows), "sha256": sha256_file(args.nigerian)}

    for name, data in result["sets"].items():
        print(f"  {name:<16} n={data.get('messages', 0):<5} "
              f"malicious={data.get('rate_malicious', 0):.1%} "
              f"suspicious+={data.get('rate_suspicious', 0):.1%} "
              f"median={data.get('median_score')} max={data.get('max_score')} "
              f"errors={data.get('errors', 0)}")

    if args.out:
        os.makedirs(os.path.dirname(args.out) or ".", exist_ok=True)
        with open(args.out, "w", encoding="utf-8") as fh:
            json.dump(result, fh, indent=1, sort_keys=True)
            fh.write("\n")
        print(f"wrote {args.out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
