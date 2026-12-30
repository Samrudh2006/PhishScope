"""Assemble the static console: engine copy + replay capture.

    python3 scripts/build_site.py --pack data/pack --site web/static
"""
from __future__ import annotations

import argparse
import json
import os
import shutil
import struct
import sys
from datetime import datetime, timezone

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from phishscope.analyzer import analyze_bytes
from phishscope.eml import parse_date
try:
    from phishscope.atomic_io import write_text
except ImportError:  # run from scripts/ with the package not yet on the path
    import os as _os, sys as _sys
    _sys.path.insert(0, _os.path.dirname(_os.path.dirname(_os.path.abspath(__file__))))
    from phishscope.atomic_io import write_text

# The module list is read from docs/engine.js, which is what the page actually loads.
# It used to be a second list kept here by hand, and it fell three modules behind
# (campaign, dom, redact): the copy this script wrote could not import, because
# report.py imports redact and analyzer imports campaign. One list, one owner.
def page_modules() -> list[str]:
    import re
    source = open("docs/engine.js", encoding="utf-8").read()
    match = re.search(r"const MODULES = \[(.*?)\]", source, re.S)
    if not match:
        raise SystemExit("no MODULES list in docs/engine.js")
    return re.findall(r'"([^"]+)"', match.group(1))


MODULES = page_modules()

TARGETS = {"phishing": 56, "ham": 24, "spam": 12}
MAX_BYTES = 120_000


def iter_pack(pack_path, index):
    with open(pack_path, "rb") as fh:
        for record in index:
            fh.seek(record["offset"])
            head = fh.read(4)
            if len(head) < 4:
                continue
            (length,) = struct.unpack("<I", head)
            yield record, fh.read(length)


def main(argv=None) -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--pack", default="data/pack")
    parser.add_argument("--site", default="docs")
    args = parser.parse_args(argv)

    engine_dir = os.path.join(args.site, "engine")
    os.makedirs(engine_dir, exist_ok=True)
    for name in MODULES:
        shutil.copyfile(f"phishscope/{name}.py", os.path.join(engine_dir, f"{name}.py"))
    # A module left behind by an older list is a copy of the engine nothing loads.
    for stale in sorted(os.listdir(engine_dir)):
        if stale.endswith(".py") and stale[: -len(".py")] not in MODULES:
            os.remove(os.path.join(engine_dir, stale))
    shutil.copyfile("phishscope/weights.json", os.path.join(engine_dir, "weights.json"))

    summary = json.load(open(os.path.join(args.pack, "summary.json")))
    picked = {label: [] for label in TARGETS}
    per_source_cap = {"phishing_pot": 30, "nazario": 26}
    counts = {}

    for name, stats in summary.items():
        if stats.get("missing"):
            continue
        index = json.load(open(os.path.join(args.pack, f"{name}.index.json")))
        for record, raw in iter_pack(os.path.join(args.pack, f"{name}.pack"), index):
            label = record["label"]
            if label not in TARGETS or len(picked[label]) >= TARGETS[label]:
                continue
            if len(raw) > MAX_BYTES or len(raw) < 400:
                continue
            if record["split"] != "test":
                continue
            key = "phishing_pot" if name == "phishing_pot" else ("nazario" if name.startswith("nazario") else "other")
            if key in per_source_cap and counts.get(key, 0) >= per_source_cap[key]:
                continue
            analysis = analyze_bytes(raw, source=record["id"]).to_dict()
            stamp = parse_date(analysis["email"].get("date", ""))
            analysis["received"] = (stamp or datetime.now(timezone.utc)).isoformat()
            analysis["label"] = label
            analysis["capture_id"] = record["id"]
            picked[label].append(analysis)
            counts[key] = counts.get(key, 0) + 1

    items = []
    for label in ("phishing", "ham", "spam"):
        items.extend(picked[label])
    items.sort(key=lambda a: a["received"])

    payload = {
        "kind": "precomputed-replay",
        "note": "Verdicts in this capture were computed by the PhishScope engine ahead of time "
                "and stored. Live scan runs the same engine in the browser.",
        "engine_version": items[0]["tool"]["version"] if items else "1.0.0",
        "counts": {label: len(picked[label]) for label in picked},
        "items": items,
    }
    out_dir = os.path.join(args.site, "data")
    os.makedirs(out_dir, exist_ok=True)
    write_text(os.path.join(out_dir, "replay.json"), json.dumps(payload))
    print(f"replay capture: {len(items)} messages {payload['counts']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
