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
ROOT_EVAL = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "eval", "results")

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
    parser.add_argument("--replay", action="store_true",
                        help="rebuild docs/data/replay.json from the pack. Off by default: the "
                             "capture is a measured artefact, not something a routine site build "
                             "should silently regenerate, and a checkout without data/pack cannot "
                             "reproduce it at all")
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

def replay_payload(pack: str) -> tuple[dict, list]:
    """The replay capture for a pack: the same bytes on every run, or it is not a capture."""
    summary = json.load(open(os.path.join(pack, "summary.json")))
    picked = {label: [] for label in TARGETS}
    timings: list[dict] = []
    per_source_cap = {"phishing_pot": 30, "nazario": 26}
    counts = {}

    for name, stats in summary.items():
        if stats.get("missing"):
            continue
        index = json.load(open(os.path.join(pack, f"{name}.index.json")))
        for record, raw in iter_pack(os.path.join(pack, f"{name}.pack"), index):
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
            # The other half of the same problem: every analysis carries how long it took, which is
            # different on every run. A stored verdict is a verdict, not a timing, so the timing is
            # dropped before it is written - otherwise no two builds of this file ever agree.
            timing = analysis.get("elapsed_ms")
            analysis.pop("elapsed_ms", None)
            stamp = parse_date(analysis["email"].get("date", ""))
            # A capture that embeds the build clock is not a capture: the fallback used to be
            # datetime.now(), so any sampled message without a parseable Date header made the
            # output differ on every run, and a checkout with data/pack produced bytes CI could
            # never reproduce. The fallback is a fixed epoch, so two runs on the same pack are
            # byte-identical and a diff in docs/data/replay.json means the pack moved.
            analysis["received"] = (stamp or datetime(1970, 1, 1, tzinfo=timezone.utc)).isoformat()
            analysis["label"] = label
            analysis["capture_id"] = record["id"]
            picked[label].append(analysis)
            timings.append({"capture_id": record["id"], "verdict": analysis.get("verdict"),
                            "elapsed_ms": timing})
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
    return payload, sorted(timings, key=lambda row: str(row["capture_id"]))


def main(argv=None) -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--pack", default="data/pack")
    parser.add_argument("--site", default="docs")
    parser.add_argument("--replay", action="store_true",
                        help="rebuild docs/data/replay.json from the pack. Off by default: the "
                             "capture is a measured artefact, not something a routine site build "
                             "should silently regenerate, and a checkout without data/pack cannot "
                             "reproduce it at all")
    args = parser.parse_args(argv)

    engine_dir = os.path.join(args.site, "engine")
    os.makedirs(engine_dir, exist_ok=True)
    for name in MODULES:
        shutil.copyfile(f"phishscope/{name}.py", os.path.join(engine_dir, f"{name}.py"))
    for stale in sorted(os.listdir(engine_dir)):
        if stale.endswith(".py") and stale[: -len(".py")] not in MODULES:
            os.remove(os.path.join(engine_dir, stale))
    shutil.copyfile("phishscope/weights.json", os.path.join(engine_dir, "weights.json"))

    if not args.replay:
        print("engine copy refreshed; the replay capture was left alone (pass --replay to rebuild "
              "it from the pack)")
        return 0

    payload, timings = replay_payload(args.pack)
    items = payload["items"]

    # The timings go beside the capture, not inside it. A capture that embeds elapsed_ms differs on
    # every run, which is why it carried none from 2 January - and check_engine_speed was reading
    # them from a stale copy of it, green for the wrong reason until the first regeneration crashed
    # it. The timing record keeps the same 92 messages and the same per-message numbers.
    timing_record = {"source": os.path.join(args.site, "data", "replay.json"),
                     "what": "wall-clock milliseconds for one message, timed inside "
                             "phishscope.analyzer while the replay capture was built",
                     "runtime": "CPython, on the machine that built the capture",
                     "engine_version": payload["engine_version"],
                     "items": timings}
    out_dir = os.path.join(args.site, "data")
    os.makedirs(out_dir, exist_ok=True)
    write_text(os.path.join(out_dir, "replay.json"), json.dumps(payload))
    write_text(os.path.join(ROOT_EVAL, "replay_timings.json"),
               json.dumps(timing_record, indent=1) + "\n")
    print(f"replay capture: {len(items)} messages {payload['counts']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
