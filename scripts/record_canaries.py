#!/usr/bin/env python3
"""Re-record the canaries against the current engine, from the corpus, on purpose.

The canaries are one real held-out message per scoring mechanism, each chosen because that
mechanism carries the message. When a deliberate model change moves a weight or a cutoff,
those recordings go stale - and the failure mode this script exists to prevent is a person
hand-picking a new message at midnight, which is how the canaries went stale in the first
place and why two of them were pointing at messages that no longer demonstrated anything.

So: the corpus decides. For each code that needs a recording, this scans the held-out test
phishing messages, keeps the ones where the code is in the top group of for-risk findings
(equal points counts as top - a tie is not an overtaking), requires the message to still flag
at the deployed cutoff, and picks one deterministically: a strict top beats a tie, then more
points, then a smaller message, then the id. It writes the bytes into the fixture directory
and records the score, the points, the source id and how many held-out phishing messages
carry that code on top.

It fails loudly rather than writing a default. A code with no qualifying message is a real
finding about the model and it is printed as one: the population, the cutoff, and the code.

    python3 scripts/record_canaries.py --codes dkim_fail spf_neutral
    python3 scripts/record_canaries.py --all-mechanisms
    python3 scripts/record_canaries.py --boundary-only     # the two messages at the cutoff
"""

from __future__ import annotations

import argparse
import json
import os
import shutil
import struct
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from phishscope.analyzer import analyze_bytes  # noqa: E402
from phishscope.evaluate import flag_threshold  # noqa: E402

PACK = os.path.join(ROOT, "data", "pack")
FIXTURES = os.path.join(ROOT, "tests", "fixtures", "canary")
EXPECTED = os.path.join(FIXTURES, "expected.json")
WEIGHTS = os.path.join(ROOT, "phishscope", "weights.json")


def cutoff() -> int:
    with open(WEIGHTS, encoding="utf-8") as fh:
        return flag_threshold(json.load(fh)["thresholds"])


def for_risk(analysis):
    findings = [f for f in analysis.findings if f.direction == "for"]
    findings.sort(key=lambda f: -f.points)
    return findings


def top_group(findings):
    """The codes that share the highest points, in order. A tie is not an overtaking."""
    if not findings:
        return []
    best = findings[0].points
    return [f for f in findings if f.points == best]


def iter_source(source: str, want_split: str, want_label: str):
    index_path = os.path.join(PACK, source + ".index.json")
    pack_path = os.path.join(PACK, source + ".pack")
    if not os.path.exists(index_path):
        return
    with open(index_path, encoding="utf-8") as fh:
        index = json.load(fh)
    with open(pack_path, "rb") as fh:
        for record in index:
            if record.get("split") != want_split or record.get("label") != want_label:
                continue
            fh.seek(record["offset"])
            header = fh.read(4)
            if len(header) < 4:
                continue
            (length,) = struct.unpack("<I", header)
            yield record, fh.read(length)


def scan(limit_source: str | None = None):
    """One pass over the held-out phishing messages: every code's carriers, and the bytes."""
    sources = sorted({name[:-11] for name in os.listdir(PACK) if name.endswith(".index.json")})
    carriers: dict[str, list[dict]] = {}
    seen = 0
    for source in sources:
        if limit_source and source != limit_source:
            continue
        for record, raw in iter_source(source, "test", "phishing"):
            analysis = analyze_bytes(raw, source=record["id"])
            seen += 1
            findings = for_risk(analysis)
            for finding in top_group(findings):
                carriers.setdefault(finding.code, []).append({
                    "id": record["id"],
                    "source": source,
                    "raw": raw,
                    "score": analysis.score,
                    "points": finding.points,
                    "strict": len([f for f in top_group(findings)]) == 1,
                })
    return carriers, seen


def pick(candidates: list[dict], cut: int) -> dict | None:
    eligible = [c for c in candidates if c["score"] >= cut]
    if not eligible:
        return None
    eligible.sort(key=lambda c: (not c["strict"], -c["points"], len(c["raw"]), c["id"]))
    return eligible[0]


def record_mechanisms(expected: dict, codes: list[str], carriers: dict, cut: int, seen: int) -> list[str]:
    problems = []
    for code in codes:
        chosen = pick(carriers.get(code, []), cut)
        if not chosen:
            problems.append(
                "%s: no held-out phishing message carries it on top and still flags at %d "
                "(scanned %d test-split phishing messages; it is in the top group on %d of them, "
                "none of which score at or above the cutoff). Record this as a mechanism that "
                "never decides a verdict at this operating point rather than inventing a fixture."
                % (code, cut, seen, len(carriers.get(code, []))))
            continue
        name = "mechanisms/%s.eml" % code
        path = os.path.join(FIXTURES, name)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "wb") as fh:
            fh.write(chosen["raw"])
        expected["_mechanisms"][code] = {
            "fixture": name,
            "score": chosen["score"],
            "points": chosen["points"],
            "source_id": chosen["id"],
            "corpus_messages_with_it_on_top": len(carriers.get(code, [])),
        }
        tie = "" if chosen["strict"] else " (tied at the top)"
        print("recorded %-26s %s score %d points %+g%s, top on %d held-out phishing messages"
              % (code, chosen["id"], chosen["score"], chosen["points"], tie, len(carriers.get(code, []))))
    return problems


def write_carriers(carriers: dict, cut: int, seen: int, flagged: int, known: list[str] | None = None) -> str:
    """The measurement the never-carrier markers are checked against.

    A marker in expected.json says "this code never carries a verdict at this cutoff". This
    file is the number behind it: for every code, how many held-out phishing messages it is
    in the top group of, and how many of those still flag. check_canary fails when a marked
    code's count is not zero, so the marker cannot outlive the fact it was written for.
    """
    out = {
        "cutoff": cut,
        "population": "held-out test-split phishing messages",
        "n_phishing_test": seen,
        "n_flagged_at_cutoff": flagged,
        "generated_by": "scripts/record_canaries.py --write-carriers",
        # Every mechanism the canaries know about, including the ones that never appear in a
        # top group: a code missing from this file and a code with a zero are different facts,
        # and a guard that cannot tell them apart reports the wrong one.
        "codes": {code: {"top_group": len(carriers.get(code, [])),
                         "top_group_and_flagged": len([c for c in carriers.get(code, []) if c["score"] >= cut])}
                  for code in sorted(set(carriers) | set(known or []))},
    }
    path = os.path.join(ROOT, "eval", "results", "mechanism_carriers.json")
    with open(path, "w", encoding="utf-8") as fh:
        json.dump(out, fh, indent=1)
        fh.write("\n")
    return path


def mark_never_carriers(expected: dict, carriers: dict, cut: int, seen: int) -> list[str]:
    """Replace the recording of a mechanism that never carries a verdict with the evidence.

    This is the honest alternative to inventing a fixture: the code is in the model, it fires,
    and at this operating point it is never the reason a held-out phishing message is flagged.
    The marker carries the cutoff, the population and the count, and check_canary fails if a
    later run finds one.
    """
    marked = []
    for code, want in sorted(expected["_mechanisms"].items()):
        items = carriers.get(code, [])
        if len([c for c in items if c["score"] >= cut]) > 0:
            continue
        expected["_mechanisms"][code] = {
            "fixture": None,
            "never_top_carrier": {
                "cutoff": cut,
                "population": "held-out test-split phishing messages",
                "checked": seen,
                "in_top_group": len(items),
                "in_top_group_and_flagged": 0,
                "evidence": "eval/results/mechanism_carriers.json",
            },
        }
        marked.append(code)
        print("marked %-26s never the top carrier at %d: top group on %d of %d held-out phishing "
              "messages, none of them flagged" % (code, cut, len(items), seen))
    return marked


def record_boundary(expected: dict, cut: int) -> list[str]:
    """The two messages either side of the cutoff, re-recorded against the deployed policy."""
    problems = []
    for name in ("flagged.eml", "just-under.eml"):
        path = os.path.join(FIXTURES, name)
        with open(path, "rb") as fh:
            analysis = analyze_bytes(fh.read(), source=name)
        expected[name] = {
            "score": analysis.score,
            "flagged": analysis.score >= cut,
            "verdict": analysis.verdict,
        }
        print("recorded %-14s score %d, %s at cutoff %d"
              % (name, analysis.score, "flagged" if analysis.score >= cut else "below", cut))
    if expected["flagged.eml"]["score"] < cut or expected["just-under.eml"]["score"] >= cut:
        problems.append(
            "the two boundary messages no longer straddle the cutoff %d (flagged %d, just-under %d): "
            "they are not a boundary test any more and need messages that do"
            % (cut, expected["flagged.eml"]["score"], expected["just-under.eml"]["score"]))
    expected["_cutoff"] = cut
    return problems


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--codes", nargs="*", default=[],
                        help="mechanism codes to re-record; omit with --all-mechanisms")
    parser.add_argument("--all-mechanisms", action="store_true")
    parser.add_argument("--boundary-only", action="store_true")
    parser.add_argument("--write-carriers", action="store_true",
                        help="scan the held-out phishing messages and write eval/results/mechanism_carriers.json")
    parser.add_argument("--mark-never-carriers", action="store_true",
                        help="replace the recording of every mechanism that never carries a verdict "
                             "at this cutoff with its evidence")
    args = parser.parse_args()

    cut = cutoff()
    with open(EXPECTED, encoding="utf-8") as fh:
        expected = json.load(fh)

    if args.write_carriers or args.mark_never_carriers:
        carriers, seen = scan()
        flagged = len([c for items in carriers.values() for c in items if c["score"] >= cut])
        # one message can appear under several codes, so count distinct ids
        flagged_ids = {c["id"] for items in carriers.values() for c in items if c["score"] >= cut}
        path = write_carriers(carriers, cut, seen, len(flagged_ids),
                              known=list(expected.get("_mechanisms", {})))
        print("wrote %s: %d held-out phishing messages, %d flagged at %d, %d code(s)"
              % (os.path.relpath(path, ROOT), seen, len(flagged_ids), cut, len(carriers)))
        if args.mark_never_carriers:
            marked = mark_never_carriers(expected, carriers, cut, seen)
            with open(EXPECTED, "w", encoding="utf-8") as fh:
                json.dump(expected, fh, indent=1)
                fh.write("\n")
            print("marked %d mechanism(s) as never the top carrier at %d" % (len(marked), cut))
        return 0

    codes = args.codes
    if args.all_mechanisms:
        codes = sorted(expected["_mechanisms"])
    if not codes and not args.boundary_only:
        print("nothing to do: pass --codes or --all-mechanisms", file=sys.stderr)
        return 2

    problems = record_boundary(expected, cut) if not codes else []
    if codes:
        carriers, seen = scan()
        print("scanned %d held-out phishing messages at cutoff %d" % (seen, cut))
        problems.extend(record_mechanisms(expected, codes, carriers, cut, seen))
        problems.extend(record_boundary(expected, cut))

    with open(EXPECTED, "w", encoding="utf-8") as fh:
        json.dump(expected, fh, indent=1)
        fh.write("\n")

    if problems:
        for problem in problems:
            print("FAIL " + problem, file=sys.stderr)
        return 1
    print("recorded %d mechanism(s) and the two boundary messages against cutoff %d" % (len(codes), cut))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
