"""Corpus scoring and metrics.

The scorer writes one JSON line per message to a cache file, so a run can be
resumed and the numbers can be recomputed without re-parsing the corpus.
"""

from __future__ import annotations

import csv
import hashlib
import importlib
import json
import math
import os
from collections import Counter, defaultdict

from .analyzer import analyze_bytes
from .corpus import read_record

POSITIVE = "phishing"

# Modules whose source decides what a score means. If any of them changes, rows
# already in a score cache were produced by a different engine and must be
# rescored rather than reused: ids are stable across engine changes, so an
# id-only cache happily mixes scores from two engines.
ENGINE_MODULES = ("analyzer", "scoring", "urls", "content", "auth", "htmlscan",
                  "attachments", "eml", "intel", "dnsq")


def features_fingerprint() -> str:
    """Short hash of the analyser sources alone: what a message's features are.

    Kept apart from ``engine_fingerprint`` because the two go stale in opposite
    directions, and the difference cost this repository a published number once.
    The URL-token fix changed which features the engine produces; the weights were
    not refit, so weights.json described a fit over codes the engine no longer
    emits, and the metrics were regenerated from it and looked fresh. The weights
    file records this hash, and scripts/check_fit_freshness.py compares it, so a
    features change with no refit is red instead of quietly stale.
    """
    digest = hashlib.sha256()
    # The extraction parameters, in the hash and derived from the object that holds them:
    # a cap that changes which evidence a message can produce changes the features, and a
    # hash over source text alone covered that only by accident of both living in one file.
    from .params import EXTRACTION
    digest.update(json.dumps(EXTRACTION, sort_keys=True).encode())
    for name in ENGINE_MODULES:
        module = importlib.import_module(f".{name}", __package__)
        path = getattr(module, "__file__", None)
        if not path:
            continue
        with open(path, "rb") as fh:
            digest.update(name.encode())
            digest.update(fh.read())
    return digest.hexdigest()[:12]


def engine_fingerprint() -> str:
    """Short hash of the analyser sources and the fitted weights.

    The weights belong in here: a refit changes every score without touching a
    single module, so a cache keyed on the sources alone silently reuses rows
    scored by the previous model and the numbers it reports describe a model that
    is no longer on disk. That happened once in this repository - a refit wrote
    "0 rows" and the evaluation would have quoted the old weights.
    """
    digest = hashlib.sha256()
    digest.update(features_fingerprint().encode())
    weights = os.path.join(os.path.dirname(os.path.abspath(__file__)), "weights.json")
    if os.path.exists(weights):
        with open(weights, "rb") as fh:
            digest.update(b"weights.json")
            digest.update(fh.read())
    return digest.hexdigest()[:12]


ENGINE = engine_fingerprint()


def fresh_ids(cache_path: str, engine: str | None = None) -> set[str]:
    """Ids in the cache that were scored by this engine."""
    wanted = engine or ENGINE
    fresh: set[str] = set()
    if not os.path.exists(cache_path):
        return fresh
    with open(cache_path, "r", encoding="utf-8") as fh:
        for line in fh:
            line = line.strip()
            if not line:
                continue
            try:
                row = json.loads(line)
            except json.JSONDecodeError:
                continue
            if row.get("engine") == wanted:
                fresh.add(row["id"])
    return fresh


def flag_threshold(thresholds: dict, key: str = "malicious") -> int:
    """The integer cutoff the shipped verdict actually uses.

    Scores are integers in 0-100, so a model threshold of 46.5 flags a message
    from 47 upward. Any evaluator that reports numbers for the shipped product
    has to use this cutoff, not a rounded or truncated version of the float.
    """
    import math
    return math.ceil(float(thresholds.get(key, 70)))


def apply_model(rows: list[dict], model: dict | None) -> list[dict]:
    """Recompute scores from cached evidence with the frozen model."""
    if not model:
        return rows
    import math

    weights = model["weights"]
    intercept = float(model["intercept"])
    thresholds = model.get("thresholds", {})
    out = []
    for row in rows:
        if row.get("verdict") == "error":
            out.append(row)
            continue
        z = intercept
        for code, points in (row.get("features") or {}).items():
            weight = weights.get(code)
            if weight is not None:
                z += weight * points
        from .scoring import Finding, evidence_ceiling, finalize_score
        score = finalize_score(set(row.get("features", {})), z, model)
        # The shipped engine applies the evidence ceiling; this path did not, so a
        # re-derived score could call a message malicious when the product calls it
        # suspicious. Same findings, same rule, or the number is not the product's.
        findings = [
            Finding(code=code, note="", points=points, category="",
                    contribution=(weights.get(code) or 0.0) * points)
            for code, points in (row.get("features") or {}).items()
        ]
        ceiling = evidence_ceiling(findings, model)
        if ceiling is not None:
            score = min(score, ceiling)
        verdict = "malicious" if score >= thresholds.get("malicious", 70) else (
            "suspicious" if score >= thresholds.get("suspicious", 40) else "benign")
        out.append({**row, "score": score, "verdict": verdict})
    return out


def modern_slice(rows: list[dict]) -> list[dict]:
    """Messages that carry real authentication evidence (a proxy for 'modern')."""
    selected = []
    for row in rows:
        auth = row.get("auth") or {}
        if row["source"] == "phishing_pot" or auth.get("spf") or auth.get("dmarc") or auth.get("dkim"):
            selected.append(row)
    return selected


# --------------------------------------------------------------------------
# Scoring pass
# --------------------------------------------------------------------------

def _score_one(record: dict) -> dict:
    raw = read_record(record)
    analysis = analyze_bytes(raw, source=record["id"])
    return {
        "id": record["id"],
        "engine": ENGINE,
        "source": record["source"],
        "label": record["label"],
        "split": record["split"],
        "score": analysis.score,
        "verdict": analysis.verdict,
        "from_domain": record.get("from_domain", ""),
        "subject": (analysis.parsed.subject or "")[:120],
        "codes": [f.code for f in analysis.findings],
        "top": [f.note for f in analysis.findings[:3]],
        "auth": {
            "spf": analysis.auth.spf.result if analysis.auth.spf else None,
            "dmarc": analysis.auth.dmarc.result if analysis.auth.dmarc else None,
            "dkim": "pass" if any(d.passed for d in analysis.auth.dkim) else ("fail" if analysis.auth.dkim else None),
        },
        "n_urls": len(analysis.urls),
        "n_attachments": len(analysis.attachments),
    }


def score_corpus(records: list[dict], cache_path: str, limit: int | None = None, workers: int | None = None) -> int:
    """Score records and append to the cache. Returns the number added."""
    done = fresh_ids(cache_path)

    pending = [r for r in records if r["id"] not in done]
    if limit is not None:
        pending = pending[:limit]
    if not pending:
        return 0

    added = 0
    os.makedirs(os.path.dirname(cache_path) or ".", exist_ok=True)
    with open(cache_path, "a", encoding="utf-8") as out:
        if workers == 0:
            for record in pending:
                out.write(json.dumps(_score_one(record)) + "\n")
                added += 1
                if added % 500 == 0:
                    out.flush()
        else:
            import multiprocessing as mp

            with mp.Pool(processes=workers) as pool:
                for row in pool.imap_unordered(_score_one, pending, chunksize=16):
                    out.write(json.dumps(row) + "\n")
                    added += 1
                    if added % 500 == 0:
                        out.flush()
    return added


def compact_cache(cache_path: str) -> tuple[int, int]:
    """Rewrite the cache with one current-engine row per id.

    Appending is what makes an interrupted run cheap, but the file then holds
    rows from older engines and earlier passes. Readers dedupe, and this keeps
    the file honest too so a row count means something again. Returns
    (lines before, rows after).
    """
    if not os.path.exists(cache_path):
        return 0, 0
    rows: dict[str, dict] = {}
    total = 0
    with open(cache_path, "r", encoding="utf-8") as fh:
        for line in fh:
            line = line.strip()
            if not line:
                continue
            total += 1
            row = json.loads(line)
            if row.get("engine") == ENGINE:
                rows[row["id"]] = row
    if total == len(rows):
        return total, total
    tmp = f"{cache_path}.tmp"
    with open(tmp, "w", encoding="utf-8") as fh:
        for row in rows.values():
            fh.write(json.dumps(row) + "\n")
    os.replace(tmp, cache_path)
    return total, len(rows)


def load_cache(cache_path: str) -> list[dict]:
    """Rows from the cache, last write wins per id and stale engines dropped."""
    by_id: dict[str, dict] = {}
    with open(cache_path, "r", encoding="utf-8") as fh:
        for line in fh:
            line = line.strip()
            if not line:
                continue
            row = json.loads(line)
            if row.get("engine") != ENGINE:
                continue
            by_id[row["id"]] = row
    return list(by_id.values())


# --------------------------------------------------------------------------
# Metrics
# --------------------------------------------------------------------------

def confusion(rows: list[dict], threshold: int) -> dict:
    tp = fp = tn = fn = 0
    for row in rows:
        predicted = row["score"] >= threshold
        actual = row["label"] == POSITIVE
        if predicted and actual:
            tp += 1
        elif predicted and not actual:
            fp += 1
        elif not predicted and actual:
            fn += 1
        else:
            tn += 1
    return {"tp": tp, "fp": fp, "tn": tn, "fn": fn}


def prf(tp: int, fp: int, fn: int) -> tuple[float, float, float]:
    precision = tp / (tp + fp) if tp + fp else 0.0
    recall = tp / (tp + fn) if tp + fn else 0.0
    f1 = 2 * precision * recall / (precision + recall) if precision + recall else 0.0
    return precision, recall, f1


def roc_auc(rows: list[dict]) -> float:
    """Rank-based AUC (Mann-Whitney U)."""
    pos = [r["score"] for r in rows if r["label"] == POSITIVE]
    neg = [r["score"] for r in rows if r["label"] != POSITIVE]
    if not pos or not neg:
        return 0.0
    pairs = sorted(((s, 1) for s in pos), reverse=True) + []
    all_scores = sorted(((s, 1) for s in pos), reverse=False)
    combined = sorted([(s, 1) for s in pos] + [(s, 0) for s in neg])
    rank_sum = 0.0
    rank = 0
    i = 0
    while i < len(combined):
        j = i
        while j < len(combined) and combined[j][0] == combined[i][0]:
            j += 1
        avg_rank = (i + 1 + j) / 2.0
        for k in range(i, j):
            if combined[k][1] == 1:
                rank_sum += avg_rank
        i = j
        rank += 1
    n_pos, n_neg = len(pos), len(neg)
    return (rank_sum - n_pos * (n_pos + 1) / 2) / (n_pos * n_neg)


def sweep(rows: list[dict], thresholds: range | None = None) -> list[dict]:
    out = []
    for threshold in thresholds or range(10, 96, 5):
        counts = confusion(rows, threshold)
        precision, recall, f1 = prf(counts["tp"], counts["fp"], counts["fn"])
        fpr = counts["fp"] / (counts["fp"] + counts["tn"]) if counts["fp"] + counts["tn"] else 0.0
        out.append(
            {
                "threshold": threshold,
                "precision": round(precision, 4),
                "recall": round(recall, 4),
                "f1": round(f1, 4),
                "false_positive_rate": round(fpr, 4),
                **counts,
            }
        )
    return out


def wilson(successes: int, total: int, z: float = 1.96) -> tuple[float, float] | None:
    """The 95% interval around a proportion, Wilson rather than the textbook one.

    A recall of 0.500 reads the same whether it came from 8 messages or 8,000, and this
    page quotes both: nazario_2005 has 8 messages in the held-out split. The Wilson
    interval is used because the normal approximation collapses to a zero-width interval
    at 0 and at 1, which is exactly where a small slice tends to land, and it stays
    inside [0, 1] where the estimate is close to a boundary.
    """
    if total <= 0:
        return None
    p = successes / total
    denominator = 1.0 + z * z / total
    centre = (p + z * z / (2 * total)) / denominator
    spread = z * math.sqrt(p * (1 - p) / total + z * z / (4 * total * total)) / denominator
    return (max(0.0, centre - spread), min(1.0, centre + spread))


def per_source(rows: list[dict], threshold: int) -> list[dict]:
    grouped: dict[str, list[dict]] = defaultdict(list)
    for row in rows:
        grouped[row["source"]].append(row)
    out = []
    for source, items in sorted(grouped.items()):
        counts = confusion(items, threshold)
        precision, recall, f1 = prf(counts["tp"], counts["fp"], counts["fn"])
        positives = sum(1 for r in items if r["label"] == POSITIVE)
        negatives = len(items) - positives
        # Every rate here is a proportion over a slice, and the slices differ in size by
        # two orders of magnitude: nazario_2005 has 8 messages and phishing_pot has 1,721.
        # The interval is part of the measurement, not a decoration on it.
        recall_ci = wilson(counts["tp"], counts["tp"] + counts["fn"])
        fp_ci = wilson(counts["fp"], negatives)
        out.append(
            {
                "source": source,
                "n": len(items),
                "positives": positives,
                "negatives": negatives,
                "precision": round(precision, 4),
                "recall": round(recall, 4),
                "recall_ci_low": round(recall_ci[0], 4) if recall_ci else None,
                "recall_ci_high": round(recall_ci[1], 4) if recall_ci else None,
                "f1": round(f1, 4),
                "fp_rate": round(counts["fp"] / negatives, 4) if negatives else None,
                "fp_rate_ci_low": round(fp_ci[0], 4) if fp_ci else None,
                "fp_rate_ci_high": round(fp_ci[1], 4) if fp_ci else None,
                "tp": counts["tp"],
                "fp": counts["fp"],
                "tn": counts["tn"],
                "fn": counts["fn"],
            }
        )
    return out


def code_impact(rows: list[dict], threshold: int) -> list[dict]:
    """How often each finding code appears in true positives vs false positives."""
    tp_counter: Counter = Counter()
    fp_counter: Counter = Counter()
    for row in rows:
        if row["score"] >= threshold:
            target = tp_counter if row["label"] == POSITIVE else fp_counter
            for code in set(row["codes"]):
                target[code] += 1
    out = []
    for code, count in tp_counter.most_common():
        out.append({"code": code, "true_positives": count, "false_positives": fp_counter.get(code, 0)})
    for code, count in fp_counter.most_common():
        if code not in tp_counter:
            out.append({"code": code, "true_positives": 0, "false_positives": count})
    return out


def errors(rows: list[dict], threshold: int, limit: int = 25) -> dict:
    fps = [r for r in rows if r["score"] >= threshold and r["label"] != POSITIVE]
    fns = [r for r in rows if r["score"] < threshold and r["label"] == POSITIVE]
    fps.sort(key=lambda r: -r["score"])
    fns.sort(key=lambda r: r["score"])
    return {"false_positives": fps[:limit], "false_negatives": fns[:limit],
            "fp_total": len(fps), "fn_total": len(fns)}


def evaluate(rows: list[dict], split: str = "test", out_dir: str = "eval/results", threshold: int = 70) -> dict:
    selected = [r for r in rows if split == "all" or r["split"] == split]
    counts = confusion(selected, threshold)
    precision, recall, f1 = prf(counts["tp"], counts["fp"], counts["fn"])
    accuracy = (counts["tp"] + counts["tn"]) / len(selected) if selected else 0.0
    auc = roc_auc(selected)
    table = sweep(selected)
    best = max(table, key=lambda r: r["f1"])
    by_source = per_source(selected, threshold)
    mistakes = errors(selected, threshold)

    ham_rows = [r for r in selected if r["label"] == "ham"]
    spam_rows = [r for r in selected if r["label"] == "spam"]
    ham_fp = sum(1 for r in ham_rows if r["score"] >= threshold)
    spam_hit = sum(1 for r in spam_rows if r["score"] >= threshold)

    summary = (
        f"{split} split: n={len(selected)} (phishing={sum(1 for r in selected if r['label']==POSITIVE)}, "
        f"spam={len(spam_rows)}, ham={len(ham_rows)})\n"
        f"threshold {threshold}: precision={precision:.3f} recall={recall:.3f} f1={f1:.3f} "
        f"accuracy={accuracy:.3f} roc_auc={auc:.3f}\n"
        f"confusion: tp={counts['tp']} fp={counts['fp']} tn={counts['tn']} fn={counts['fn']}\n"
        f"ham false-positive rate: {ham_fp}/{len(ham_rows)} = {ham_fp/len(ham_rows):.3f}\n"
        f"spam caught: {spam_hit}/{len(spam_rows)} = {spam_hit/len(spam_rows) if spam_rows else 0:.3f}\n"
        f"best F1 in sweep: {best['f1']:.3f} at threshold {best['threshold']}"
    )

    os.makedirs(out_dir, exist_ok=True)
    result = {
        "split": split,
        "threshold": threshold,
        "n": len(selected),
        "counts": counts,
        "precision": round(precision, 4),
        "recall": round(recall, 4),
        "f1": round(f1, 4),
        "accuracy": round(accuracy, 4),
        "roc_auc": round(auc, 4),
        "ham_false_positive_rate": round(ham_fp / len(ham_rows), 4) if ham_rows else None,
        "spam_detection_rate": round(spam_hit / len(spam_rows), 4) if spam_rows else None,
        "sweep": table,
        "per_source": by_source,
        "code_impact": code_impact(selected, threshold),
        "errors": mistakes,
        "summary": summary,
    }
    with open(os.path.join(out_dir, f"metrics_{split}.json"), "w", encoding="utf-8") as fh:
        json.dump({k: v for k, v in result.items() if k != "errors"}, fh, indent=2)
    with open(os.path.join(out_dir, f"sweep_{split}.csv"), "w", encoding="utf-8", newline="") as fh:
        writer = csv.DictWriter(fh, fieldnames=list(table[0].keys()))
        writer.writeheader()
        writer.writerows(table)
    with open(os.path.join(out_dir, f"per_source_{split}.csv"), "w", encoding="utf-8", newline="") as fh:
        writer = csv.DictWriter(fh, fieldnames=list(by_source[0].keys()))
        writer.writeheader()
        writer.writerows(by_source)
    with open(os.path.join(out_dir, f"code_impact_{split}.csv"), "w", encoding="utf-8", newline="") as fh:
        writer = csv.DictWriter(fh, fieldnames=["code", "true_positives", "false_positives"])
        writer.writeheader()
        writer.writerows(result["code_impact"])
    with open(os.path.join(out_dir, f"errors_{split}.md"), "w", encoding="utf-8") as fh:
        fh.write(f"# Errors at threshold {threshold} ({split} split)\n\n")
        fh.write(f"## False positives ({mistakes['fp_total']})\n\n")
        for row in mistakes["false_positives"]:
            fh.write(f"- `{row['score']}` {row['source']} `{row['from_domain']}` {row['subject'][:90]}\n")
            for note in row["top"]:
                fh.write(f"  - {note}\n")
        fh.write(f"\n## False negatives ({mistakes['fn_total']})\n\n")
        for row in mistakes["false_negatives"]:
            fh.write(f"- `{row['score']}` {row['source']} `{row['from_domain']}` {row['subject'][:90]}\n")
            for note in row["top"]:
                fh.write(f"  - {note}\n")
    with open(os.path.join(out_dir, f"predictions_{split}.csv"), "w", encoding="utf-8", newline="") as fh:
        writer = csv.writer(fh)
        writer.writerow(["id", "source", "label", "split", "score", "verdict", "from_domain", "subject"])
        for row in selected:
            writer.writerow([row["id"], row["source"], row["label"], row["split"], row["score"],
                             row["verdict"], row["from_domain"], row["subject"]])
    return result
