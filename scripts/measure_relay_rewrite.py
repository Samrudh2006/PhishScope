"""Does a mailing-list relay rewrite explain the false positives, and what would fixing it cost?

The modern-mail false-positive rate is the weakest number in this project, and the
slice test landed on a concrete mechanism: 10 of the 11 benign messages that cross
the malicious line carry ``return_path_mismatch``. A list relay rewrites the
envelope sender to its own bounce address, so a reply that arrived through
``users.flink.apache.org`` has a Return-Path on the list's domain and a From on the
poster's - which the engine reads as spoofing.

The engine already knows a list's own domains (``eml.list_domains``, read from
List-Id and List-Post) and already uses them for link scoring. This measures what
would happen if the two identity findings used them too:

    exempt return_path_mismatch (5 points) when the Return-Path domain is the
    registrable domain of a list the message names in List-Id or List-Post, and
    reply_to_mismatch (7 points) when Reply-To points at that same list.

Measured on the held-out split with the shipped scores, so the rule is chosen here
and scored there. The cost side is reported the same way as the gain: every
phishing message that would fall below the line is listed by source.

    python3 scripts/measure_relay_rewrite.py --pack data/pack --out eval/results/relay_rewrite.json

Nothing here changes the engine, a weight or a threshold. The rule is measured,
not shipped.
"""

from __future__ import annotations

import argparse
import csv
import json
import os
import struct
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from phishscope import intel
from phishscope.analyzer import analyze_bytes
from phishscope.eml import list_domains, parse_email
from phishscope.evaluate import flag_threshold
from phishscope.scoring import load_model

MODEL = load_model()
THRESHOLDS = dict(MODEL.get("thresholds", {})) if MODEL else {}
LINE = flag_threshold(THRESHOLDS)


def iter_pack(pack_path: str, index: list[dict]):
    with open(pack_path, "rb") as fh:
        for record in index:
            fh.seek(record["offset"])
            header = fh.read(4)
            if len(header) < 4:
                continue
            (length,) = struct.unpack("<I", header)
            yield record, fh.read(length)


def load_raw(pack_dir: str) -> dict:
    """id -> raw bytes for every packed message."""
    out = {}
    for name in sorted(os.listdir(pack_dir)):
        if not name.endswith(".index.json"):
            continue
        source = name[: -len(".index.json")]
        with open(os.path.join(pack_dir, name), encoding="utf-8") as fh:
            index = json.load(fh)
        for record, raw in iter_pack(os.path.join(pack_dir, f"{source}.pack"), index):
            out[record["id"]] = raw
    return out


def relay_points(raw: bytes, require_received: bool = False) -> tuple[int, dict]:
    """Points the rule would remove from this message, and why.

    ``require_received`` is the stricter variant: the list's domain must also
    appear in a Received header, so a message cannot claim the exemption by
    carrying a List-Id header alone. A real relay leaves that hop.
    """
    parsed = parse_email(raw)
    list_orgs = {intel.registrable_domain(host) for host in list_domains(parsed)}
    list_orgs.discard("")
    if not list_orgs:
        return 0, {"list": False}
    if require_received:
        hops = " ".join(parsed.received).lower()
        list_orgs = {org for org in list_orgs if org and org in hops}
        if not list_orgs:
            return 0, {"list": True, "received": False}

    detail = {"list": True, "list_orgs": sorted(list_orgs), "points": 0}
    return_path = (parsed.return_path or "").lower()
    if return_path and "@" in return_path:
        rp_org = intel.registrable_domain(return_path.split("@")[-1])
        if rp_org and rp_org in list_orgs:
            detail["return_path"] = rp_org
            detail["points"] += 5
    reply_orgs = {intel.registrable_domain(a.split("@")[-1])
                  for a in parsed.reply_to if "@" in a}
    reply_orgs.discard("")
    if reply_orgs & list_orgs:
        detail["reply_to"] = sorted(reply_orgs & list_orgs)
        detail["points"] += 7
    return detail["points"], detail


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--pack", default="data/pack")
    parser.add_argument("--predictions", default="eval/results/predictions_test.csv")
    parser.add_argument("--out", default="eval/results/relay_rewrite.json")
    args = parser.parse_args()

    raw_by_id = load_raw(args.pack)
    print(f"packed messages loaded: {len(raw_by_id)}")

    rows = []
    with open(args.predictions, newline="", encoding="utf-8") as fh:
        for row in csv.DictReader(fh):
            raw = raw_by_id.get(row["id"])
            if raw is None:
                continue
            points, detail = relay_points(raw)
            strict_points, _ = relay_points(raw, require_received=True)
            analysis = analyze_bytes(raw, source=row["id"])
            rows.append({
                "id": row["id"],
                "source": row["source"],
                "label": row["label"],
                "modern": row.get("modern_slice") == "1",
                "score": analysis.score,
                "codes": [f.code for f in analysis.findings if f.points > 0],
                "relay_points": points,
                "strict_points": strict_points,
                "relay": detail,
                "new_score": max(0, analysis.score - points),
                "strict_score": max(0, analysis.score - strict_points),
            })
    print(f"test-split messages scored: {len(rows)}")

    def confusion(items: list[dict], key: str) -> dict:
        flagged = [r for r in items if r[key] >= LINE]
        tp = sum(1 for r in flagged if r["label"] == "phishing")
        fp = sum(1 for r in flagged if r["label"] != "phishing")
        pos = sum(1 for r in items if r["label"] == "phishing")
        neg = len(items) - pos
        return {"flagged": len(flagged), "tp": tp, "fp": fp,
                "recall": round(tp / pos, 4) if pos else None,
                "fpr": round(fp / neg, 4) if neg else None, "pos": pos, "neg": neg}

    before = confusion(rows, "score")
    after = confusion(rows, "new_score")
    strict = confusion(rows, "strict_score")
    lost = [r for r in rows if r["label"] == "phishing" and r["score"] >= LINE > r["new_score"]]
    saved = [r for r in rows if r["label"] != "phishing" and r["score"] >= LINE > r["new_score"]]
    lost_strict = [r for r in rows if r["label"] == "phishing" and r["score"] >= LINE > r["strict_score"]]
    saved_strict = [r for r in rows if r["label"] != "phishing" and r["score"] >= LINE > r["strict_score"]]
    phishing_with_list = [r for r in rows if r["label"] == "phishing" and r["relay"]["list"]]
    phishing_exemptible = [r for r in rows if r["label"] == "phishing" and r["relay_points"] > 0]
    modern = [r for r in rows if r["modern"]]

    by_source = {}
    for source in sorted({r["source"] for r in rows}):
        items = [r for r in rows if r["source"] == source]
        by_source[source] = {"before": confusion(items, "score"),
                             "after": confusion(items, "new_score"),
                             "relay_points_applied": sum(1 for r in items if r["relay_points"])}

    result = {
        "generated_by": "scripts/measure_relay_rewrite.py",
        "line": LINE,
        "rule": "drop return_path_mismatch (5) when Return-Path is a listed list's "
                "registrable domain; drop reply_to_mismatch (7) when Reply-To is that list",
        "split": "test",
        "n": len(rows),
        "before": before,
        "after": after,
        "modern_slice": {"before": confusion(modern, "score"), "after": confusion(modern, "new_score"),
                         "strict_after": confusion(modern, "strict_score")},
        "strict_variant": {
            "rule": "same, but the list domain must also appear in a Received header",
            "after": strict,
            "lost_true_positives": len(lost_strict),
            "saved_false_positives": len(saved_strict),
        },
        "phishing_with_list_headers": len(phishing_with_list),
        "phishing_exemptible": [{"id": r["id"], "source": r["source"], "score": r["score"]}
                                for r in phishing_exemptible],
        "lost_true_positives": [{"id": r["id"], "source": r["source"], "score": r["score"],
                                 "new_score": r["new_score"], "codes": r["codes"]} for r in lost],
        "saved_false_positives": [{"id": r["id"], "source": r["source"], "score": r["score"],
                                   "new_score": r["new_score"], "codes": r["codes"]} for r in saved],
        "messages_with_list_headers": sum(1 for r in rows if r["relay"]["list"]),
        "by_label": {label: {"before": confusion([r for r in rows if r["label"] == label], "score"),
                             "after": confusion([r for r in rows if r["label"] == label], "new_score"),
                             "strict_after": confusion([r for r in rows if r["label"] == label], "strict_score")}
                     for label in sorted({r["label"] for r in rows})},
        "by_source": by_source,
    }
    with open(args.out, "w", encoding="utf-8") as fh:
        json.dump(result, fh, indent=1, sort_keys=True)
        fh.write("\n")

    print(f"line {LINE}; before: TP {before['tp']} FP {before['fp']} "
          f"(recall {before['recall']}, fpr {before['fpr']})")
    print(f"           after:  TP {after['tp']} FP {after['fp']} "
          f"(recall {after['recall']}, fpr {after['fpr']})")
    print(f"strict variant: TP {strict['tp']} FP {strict['fp']} "
          f"(lost {len(lost_strict)}, saved {len(saved_strict)})")
    print(f"phishing with list headers {len(phishing_with_list)}, "
          f"phishing that would be exempt {len(phishing_exemptible)}")
    print(f"lost true positives {len(lost)}, saved false positives {len(saved)}, "
          f"messages carrying list headers {result['messages_with_list_headers']}")
    for label, blocks in result["by_label"].items():
        print("  %s: before %d flagged of %d, after %d"
              % (label, blocks["before"]["flagged"],
                 blocks["before"]["pos"] + blocks["before"]["neg"], blocks["after"]["flagged"]))
    print(f"modern slice before {result['modern_slice']['before']}")
    print(f"modern slice after  {result['modern_slice']['after']}")
    for item in lost:
        print(f"  LOST {item['source']} score {item['score']}->{item['new_score']} {item['codes'][:3]}")
    print(f"wrote {args.out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
