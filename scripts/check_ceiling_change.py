#!/usr/bin/env python3
"""What the evidence ceiling changed, measured on the held-out split.

The fix is one condition: a message with nothing arguing for risk is capped below the
suspicious band. It made a clean, fully authenticated message read as benign, which is what
it was for. The question a fix like that has to answer is the other side: which messages
moved, and did any of them deserve to stay where they were.

So this scores the held-out split twice - once with the engine as it was before the change
(a git worktree at the parent commit), once with the engine now - and reports every band
change, split by label. A phishing message that fell from malicious to benign would be a
cost, and it would be in this file rather than in an argument.

    python3 scripts/measure_ceiling_change.py --old /tmp/old
    python3 scripts/measure_ceiling_change.py --check   # the default: is the file current?
"""

from __future__ import annotations

import argparse
import json
import re
import os
import subprocess
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
OUT = os.path.join(ROOT, "eval", "results", "ceiling_change.json")

CHILD = r'''
import json, sys, os
sys.path.insert(0, {root!r})
from phishscope.analyzer import analyze_bytes
rows = json.load(open({rows!r}))
out = []
for path, message_id in rows:
    with open(path, "rb") as fh:
        analysis = analyze_bytes(fh.read(), source=message_id)
    out.append([message_id, analysis.score, analysis.verdict])
json.dump(out, open({dest!r}, "w"))
'''


def test_rows(limit: int = 0) -> list[list[str]]:
    """(path, id) for every held-out message, from the committed manifest and pack index."""
    manifest = json.load(open(os.path.join(ROOT, "eval", "corpus_manifest.json")))
    rows = [[m["id"], m["split"]] for m in manifest["messages"]]
    if limit:
        rows = rows[:limit]
    return rows


def paths_for(ids: list[str]) -> list[list[str]]:
    """Map ids to their packed file paths, reading each source's index once."""
    wanted: dict[str, set[str]] = {}
    for message_id in ids:
        source = message_id.split(":", 1)[0]
        wanted.setdefault(source, set()).add(message_id)
    found = []
    for source, wanted_ids in wanted.items():
        index_path = os.path.join(ROOT, "data", "pack", f"{source}.index.json")
        if not os.path.exists(index_path):
            continue
        index = json.load(open(index_path))
        records = index["records"] if isinstance(index, dict) and "records" in index else index
        for record in records:
            if record["id"] in wanted_ids:
                found.append([record["id"], source])
    return found


def score_with(root: str, dest: str) -> list:
    """Score the held-out split with the package at ``root``."""
    ids = [message_id for message_id, split in test_rows() if split == "test"]
    packed = paths_for(ids)
    payload = [[os.path.join(ROOT, "data", "pack", f"{source}.pack"), message_id]
               for message_id, source in packed]
    rows_file = dest + ".rows.json"
    with open(rows_file, "w", encoding="utf-8") as fh:
        json.dump(payload, fh)
    script = CHILD.format(root=root, rows=rows_file, dest=dest)
    subprocess.run([sys.executable, "-c", script], check=True)
    with open(dest, encoding="utf-8") as fh:
        return json.load(fh)


CEILING_SENTENCE = re.compile(
    r"(\d[\d,]*) of ([\d,]+) messages changed band, (\d[\d,]*) of them legitimate mail"
    r"[^.]*?(\d[\d,]*) phishing")


def main(argv=None) -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--old", help="path to a worktree of the engine before the change")
    parser.add_argument("--write", action="store_true", help="regenerate the committed file")
    args = parser.parse_args(argv)

    if not args.write:
        if not os.path.exists(OUT):
            print("eval/results/ceiling_change.json is missing: run with --write")
            return 1
        committed = json.load(open(OUT))
        # The file on its own proves nothing: printing its numbers back is what a report does.
        # The claim a reader meets is the sentence in the README, so that sentence is compared
        # with the file - the count that moved, the split it moved from, and the split of the
        # ones that are now benign, which is a different number from the ones that moved.
        sentence = CEILING_SENTENCE.search(open(os.path.join(ROOT, "README.md"),
                                                encoding="utf-8").read())
        if not sentence:
            print("README no longer carries the ceiling-change sentence: nothing to compare, "
                  "so this guard examined nothing")
            return 1
        moved, scored, ham, phishing = (int(value.replace(",", "")) for value in sentence.groups())
        problems = []
        if moved != committed["changed"]:
            problems.append("README says %d messages changed band; %s says %d"
                            % (moved, os.path.relpath(OUT, ROOT), committed["changed"]))
        if scored != committed["scored"]:
            problems.append("README says %s messages were scored; the file says %s"
                            % (sentence.group(2), committed["scored"]))
        if ham != committed["by_label"]["ham"]:
            problems.append("README says %d of them are legitimate mail; the file says %d"
                            % (ham, committed["by_label"]["ham"]))
        if phishing != committed["by_label"]["phishing"]:
            problems.append("README says %d are phishing; the file says %d"
                            % (phishing, committed["by_label"]["phishing"]))
        if problems:
            for problem in problems:
                print("  " + problem)
            return 1
        print(f"ok  ceiling change on record and in the README: {committed['changed']} of "
              f"{committed['scored']} moved band, {committed['by_label']['ham']} of them "
              f"legitimate mail, {committed['by_label']['phishing']} phishing")
        return 0

    if not args.old:
        print("--write needs --old pointing at a worktree of the engine before the change")
        return 1
    old = score_with(os.path.abspath(args.old), "/tmp/ceiling_old.json")
    new = score_with(ROOT, "/tmp/ceiling_new.json")
    old_map = {row[0]: row[1:] for row in old}
    new_map = {row[0]: row[1:] for row in new}
    labels = {m["id"]: m["label"] for m in
              json.load(open(os.path.join(ROOT, "eval", "corpus_manifest.json")))["messages"]}

    changes = []
    for message_id, (old_score, old_verdict) in old_map.items():
        if message_id not in new_map:
            continue
        new_score, new_verdict = new_map[message_id]
        if old_verdict != new_verdict:
            changes.append({"id": message_id, "label": labels.get(message_id, "?"),
                            "old_score": old_score, "old_verdict": old_verdict,
                            "new_score": new_score, "new_verdict": new_verdict})

    summary = {
        "what": "held-out messages whose verdict band changed when the evidence ceiling stopped "
                "counting labels and exculpatory findings as evidence",
        "scored": len(new_map),
        "changed": len(changes),
        "by_label": {label: sum(1 for c in changes if c["label"] == label)
                     for label in sorted({c["label"] for c in changes})},
        "phishing_moved_down": sum(1 for c in changes
                                   if c["label"] == "phishing" and c["new_verdict"] != "malicious"),
        "ham_moved_down": sum(1 for c in changes
                              if c["label"] != "phishing" and c["new_verdict"] == "benign"),
        "examples": changes[:10],
        "engine_before": "efdfbc2^",
        "engine_after": "efdfbc2",
    }
    with open(OUT, "w", encoding="utf-8") as fh:
        json.dump(summary, fh, indent=2)
        fh.write("\n")
    print(f"{summary['changed']} of {summary['scored']} moved band; "
          f"{summary['phishing_moved_down']} phishing moved down, {summary['ham_moved_down']} ham moved to benign")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
