"""Stream the local corpus in arrival order and measure what state does to it.

The gate-pack measurement in ``scripts/measure_stream.py`` is 300 messages: enough
to show the mechanism, too small for the per-domain history to mean anything,
because almost every sender appears once. This script runs the same three
configurations over every corpus source present under ``data/raw`` (Nazario
phishing mailboxes and the SpamAssassin ham/spam sets), de-duplicated the way
``phishscope.corpus`` does it, and ordered by the message's own Date header -
a queue arrives in time order, not in corpus order.

Run one configuration per invocation so a long run stays inside a shell's
timeout, then combine:

    python3 scripts/measure_stream_corpus.py --config static
    python3 scripts/measure_stream_corpus.py --config baseline
    python3 scripts/measure_stream_corpus.py --config suppressed
    python3 scripts/measure_stream_corpus.py --combine
"""

from __future__ import annotations

import argparse
import email.utils
import json
import os
import resource
import re
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from phishscope import scoring                          # noqa: E402
from phishscope.analyzer import analyze_bytes            # noqa: E402
from phishscope.corpus import build_manifest, read_record  # noqa: E402
from phishscope.stream import State, Triage              # noqa: E402

SOURCES = ("nazario", "spamassassin")
DATE_RE = re.compile(rb"(?im)^date:\s*(.+)$")


def message_date(raw: bytes) -> float:
    match = DATE_RE.search(raw[:8192])
    if not match:
        return 0.0
    try:
        parsed = email.utils.parsedate_to_datetime(match.group(1).decode("latin-1").strip())
    except (TypeError, ValueError):
        return 0.0
    if parsed is None:
        return 0.0
    return parsed.timestamp()


SOURCE_FILES = [
    ("nazario_0", "mbox", "phishing", "phishing0.mbox"),
    ("nazario_1", "mbox", "phishing", "phishing1.mbox"),
    ("nazario_2", "mbox", "phishing", "phishing2.mbox"),
    ("nazario_3", "mbox", "phishing", "phishing3.mbox"),
    ("nazario_2005", "mbox", "phishing", "20051114.mbox"),
    ("spamassassin_easy_ham", "dir", "ham", "easy_ham"),
    ("spamassassin_easy_ham_2", "dir", "ham", "easy_ham_2"),
    ("spamassassin_hard_ham", "dir", "ham", "hard_ham"),
    ("spamassassin_spam", "dir", "spam", "spam"),
    ("spamassassin_spam_2", "dir", "spam", "spam_2"),
]


def build_cache(cache_path: str, data_dir: str = "data/raw", only: str | None = None) -> int:
    """Build the cache for one source (``only``) or for every source."""
    if only:
        targets = [row for row in SOURCE_FILES if row[0] == only]
        if not targets:
            raise SystemExit(f"unknown source {only!r}; known: {[r[0] for r in SOURCE_FILES]}")
    else:
        targets = SOURCE_FILES
    return _build_cache(cache_path, data_dir, targets)


def _build_cache(cache_path: str, data_dir: str, targets: list) -> int:
    """Read every source once, de-duplicate, order by Date, write the cache.

    ``read_record`` re-reads a whole mailbox per message, which makes building
    the ordered stream quadratic and is why a first attempt at this measurement
    never finished inside a shell limit. Iterating each mailbox once is linear.
    """
    from phishscope.corpus import _dedupe_key, _iter_dir, _iter_mbox, read_prefix

    seen: set[str] = set()
    rows: list[dict] = []
    for name, kind, label, rel in targets:
        path = os.path.join(data_dir, rel)
        if not os.path.exists(path):
            continue
        iterator = _iter_mbox(path) if kind == "mbox" else _iter_dir(path)
        for item_id, item in iterator:
            raw = read_prefix(item) if isinstance(item, str) else item
            if not raw:
                continue
            key = _dedupe_key(raw)
            if key in seen:
                continue
            seen.add(key)
            rows.append({
                "record": {"id": f"{name}:{item_id}", "source": name, "label": label},
                "when": message_date(raw),
                "raw": raw.decode("latin-1"),
            })
    rows.sort(key=lambda r: (r["when"], r["record"]["id"]))
    with open(cache_path, "w", encoding="utf-8") as fh:
        for row in rows:
            fh.write(json.dumps(row) + "\n")
    return len(rows)


def load_stream(manifest_path: str, parts_dir: str, cache_path: str | None = None) -> list[dict]:
    """Ordered stream, cached to JSONL once.

    Reading an mbox record re-reads the whole mailbox, so building the ordered
    stream is quadratic in the mailbox size and dominates a measurement run.
    The cache turns every later configuration into a straight read.
    """
    if cache_path and os.path.exists(cache_path):
        rows = []
        with open(cache_path, "r", encoding="utf-8") as fh:
            for line in fh:
                row = json.loads(line)
                row["raw"] = row["raw"].encode("latin-1")
                rows.append(row)
        return rows
    if not os.path.exists(manifest_path):
        manifest = build_manifest("data/raw", manifest_path, parts_dir=parts_dir)
        print(f"built manifest: {manifest['total']} records", file=sys.stderr)
    with open(manifest_path, "r", encoding="utf-8") as fh:
        records = json.load(fh)["records"]
    records = [r for r in records if r["source"].split("_")[0] in SOURCES]
    rows = []
    for record in records:
        raw = read_record(record)
        if not raw:
            continue
        rows.append({"record": record, "raw": raw, "when": message_date(raw)})
    rows.sort(key=lambda r: (r["when"], r["record"]["id"]))
    if cache_path:
        with open(cache_path, "w", encoding="utf-8") as fh:
            for row in rows:
                fh.write(json.dumps({"record": row["record"], "when": row["when"],
                                     "raw": row["raw"].decode("latin-1")}) + "\n")
    return rows


def metrics(rows: list[dict], verdicts: list[str]) -> dict:
    tp = fp = fn = tn = 0
    for row, verdict in zip(rows, verdicts):
        truth = row["record"]["label"] == "phishing"
        called = verdict == "malicious"
        if truth and called:
            tp += 1
        elif truth:
            fn += 1
        elif called:
            fp += 1
        else:
            tn += 1
    precision = tp / (tp + fp) if tp + fp else 0.0
    recall = tp / (tp + fn) if tp + fn else 0.0
    return {
        "n": len(rows), "tp": tp, "fp": fp, "fn": fn, "tn": tn,
        "precision": round(precision, 4), "recall": round(recall, 4),
        "f1": round(2 * precision * recall / (precision + recall), 4) if precision + recall else 0.0,
    }


def run(rows: list[dict], config: str) -> dict:
    model = scoring.load_model()
    threshold = int(model["thresholds"]["malicious"]) if model else 47
    state = State()
    triage = Triage(state=state)
    verdicts: list[str] = []
    suppressed_rows = []
    adjusted = changed = withheld = 0
    started = time.time()
    for row in rows:
        if config == "static":
            analysis = analyze_bytes(row["raw"])
            verdicts.append(analysis.verdict)
            continue
        analysis, verdict = triage.message(row["raw"], sensor="corpus")
        verdicts.append(verdict.verdict)
        if verdict.score != verdict.static_score:
            adjusted += 1
        if verdict.verdict != analysis.verdict:
            changed += 1
        if verdict.suppressed:
            suppressed_rows.append(row)
        if getattr(verdict, "suppression_withheld", False):
            withheld += 1
        if config == "suppressed" and not verdict.suppressed \
                and verdict.verdict == "malicious" and row["record"]["label"] != "phishing" \
                and verdict.baseline.from_domain:
            state.mark_benign(verdict.baseline.from_domain,
                              "first flagged message from this domain was not phishing",
                              analyst="measure_stream_corpus")
    elapsed = time.time() - started
    overall = metrics(rows, verdicts)
    half = len(rows) // 2
    second_half = metrics(rows[half:], verdicts[half:])
    return {
        "config": config,
        "threshold": threshold,
        "overall": overall,
        "second_half": second_half,
        "messages": len(rows),
        "adjusted_scores": adjusted,
        "verdicts_changed": changed,
        "suppressions": len(state.suppressions),
        "messages_suppressed": len(suppressed_rows),
        "suppressed_phishing": sum(1 for r in suppressed_rows if r["record"]["label"] == "phishing"),
        "suppression_withheld": withheld,
        "suppressed_ham": sum(1 for r in suppressed_rows if r["record"]["label"] == "ham"),
        "suppressed_spam": sum(1 for r in suppressed_rows if r["record"]["label"] == "spam"),
        "peak_rss_mb": round(resource.getrusage(resource.RUSAGE_SELF).ru_maxrss / 1024, 1),
        "elapsed_s": round(elapsed, 1),
        "messages_per_second": round(len(rows) / elapsed, 1) if elapsed else 0.0,
        "state": state.stats(),
        "measured_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
    }


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--config", choices=["static", "baseline", "suppressed"])
    parser.add_argument("--combine", action="store_true")
    parser.add_argument("--manifest", default="eval/results/stream_corpus_manifest.json")
    parser.add_argument("--parts", default="/tmp/stream_parts")
    parser.add_argument("--out", default="eval/results/stream_corpus.json")
    parser.add_argument("--limit", type=int)
    parser.add_argument("--cache", default="/tmp/stream_cache.jsonl",
                        help="ordered stream cache, built on first use")
    parser.add_argument("--build-cache", action="store_true",
                        help="build the ordered stream cache and exit")
    parser.add_argument("--only", help="with --build-cache, one source name")
    parser.add_argument("--merge", nargs="*", help="merge per-source cache files into --cache")
    args = parser.parse_args()

    if args.combine:
        payload = {"measured_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                   "sources": ["nazario (phishing)", "spamassassin (ham, spam)"],
                   "note": ("Local corpus streamed in Date-header order. The phishing_pot "
                            "source is absent from this run: its repository tarball is over "
                            "1.3 GB and did not finish downloading inside the workspace's "
                            "per-command limit, so these rows are Nazario phishing plus "
                            "SpamAssassin ham and spam, not the 16,786-message benchmark "
                            "corpus."),
                   "configs": []}
        for config in ("static", "baseline", "suppressed"):
            path = f"/tmp/stream_{config}.json"
            if os.path.exists(path):
                with open(path, "r", encoding="utf-8") as fh:
                    payload["configs"].append(json.load(fh))
        os.makedirs(os.path.dirname(args.out), exist_ok=True)
        with open(args.out, "w", encoding="utf-8") as fh:
            json.dump(payload, fh, indent=2)
            fh.write("\n")
        print(f"{'config':<12} {'prec':>6} {'rec':>6} {'f1':>6} {'fp':>5} {'fn':>5} {'rss MB':>7} {'msg/s':>7}")
        for row in payload["configs"]:
            o = row["overall"]
            print(f"{row['config']:<12} {o['precision']:>6.3f} {o['recall']:>6.3f} {o['f1']:>6.3f} "
                  f"{o['fp']:>5} {o['fn']:>5} {row['peak_rss_mb']:>7.1f} {row['messages_per_second']:>7.1f}")
            h = row["second_half"]
            print(f"{'  second half':<12} {h['precision']:>6.3f} {h['recall']:>6.3f} {h['f1']:>6.3f} "
                  f"{h['fp']:>5} {h['fn']:>5}")
        print(f"wrote {args.out}")
        return 0

    if args.build_cache:
        count = build_cache(args.cache, only=args.only)
        print(f"cached {count} messages from {args.only or 'every source'} at {args.cache}")
        return 0
    if args.merge:
        rows = []
        seen: set[str] = set()
        for path in args.merge:
            with open(path, "r", encoding="utf-8") as fh:
                for line in fh:
                    row = json.loads(line)
                    if row["record"]["id"] in seen:
                        continue
                    seen.add(row["record"]["id"])
                    rows.append(row)
        rows.sort(key=lambda r: (r["when"], r["record"]["id"]))
        with open(args.cache, "w", encoding="utf-8") as fh:
            for row in rows:
                fh.write(json.dumps(row) + "\n")
        print(f"merged {len(rows)} messages into {args.cache}")
        return 0

    rows = load_stream(args.manifest, args.parts, args.cache)
    if args.limit:
        rows = rows[: args.limit]
    result = run(rows, args.config)
    with open(f"/tmp/stream_{args.config}.json", "w", encoding="utf-8") as fh:
        json.dump(result, fh, indent=2)
    print(json.dumps({k: result[k] for k in ("config", "messages", "overall", "second_half",
                                             "verdicts_changed", "messages_suppressed",
                                             "suppressed_phishing", "peak_rss_mb",
                                             "messages_per_second")}, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
