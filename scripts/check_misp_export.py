"""Check that every MISP event PhishScope writes is one MISP can read.

The export is plain JSON built by `phishscope/misp.py`; this is the other half of
the pair. It runs the exporter over real messages from the corpus, then asks
PyMISP - the library MISP itself ships - to do three things with each event:

1. parse it into a MISPEvent without an error,
2. read back every attribute with the same type, category and value, and
3. accept every (type, category) pair against MISP's own matrix, which PyMISP
   ships as data/describeTypes.json.

That is not the same as importing it into a live instance, and this file says so:
an import needs a MISP server, which is not available in this environment. The
README says the same sentence next to the claim.

The counts it measures are committed to eval/results/misp_export.json, and the
default mode fails when that file no longer matches what the corpus produces, so
the number in the README and on the facts page cannot drift from the measurement.

    pip install pymisp
    python scripts/check_misp_export.py --require          # measure, compare with the committed file
    python scripts/check_misp_export.py --require --write  # re-record it
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import struct
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from phishscope import misp
from phishscope.analyzer import analyze_bytes

REQUIRED_EVENT_KEYS = ("uuid", "info", "distribution", "threat_level_id", "analysis", "Attribute")


def fixture_messages(fixture_dir: str) -> list[tuple[str, bytes]]:
    """The committed message set CI measures, in the order its manifest lists them."""
    manifest_path = os.path.join(fixture_dir, "manifest.json")
    if not os.path.exists(manifest_path):
        return []
    out: list[tuple[str, bytes]] = []
    for entry in json.load(open(manifest_path, encoding="utf-8")):
        path = os.path.join(fixture_dir, entry["file"])
        with open(path, "rb") as fh:
            raw = fh.read()
        digest = hashlib.sha256(raw).hexdigest()
        if digest != entry["sha256"]:
            raise SystemExit("%s does not match the sha256 in the manifest; the fixture set changed"
                             % entry["file"])
        out.append((entry["corpus_id"], raw))
    return out


def sample_messages(pack_dir: str, limit: int) -> list[tuple[str, bytes]]:
    """Real phishing messages from the corpus, in a stable order."""
    out: list[tuple[str, bytes]] = []
    summary_path = os.path.join(pack_dir, "summary.json")
    if not os.path.exists(summary_path):
        return out
    summary = json.load(open(summary_path, encoding="utf-8"))
    for name in sorted(summary):
        if summary[name].get("missing"):
            continue
        index_path = os.path.join(pack_dir, "%s.index.json" % name)
        pack_path = os.path.join(pack_dir, "%s.pack" % name)
        if not (os.path.exists(index_path) and os.path.exists(pack_path)):
            continue
        index = json.load(open(index_path, encoding="utf-8"))
        with open(pack_path, "rb") as fh:
            for record in index:
                if len(out) >= limit:
                    return out
                if record.get("label") != "phishing":
                    continue
                fh.seek(record["offset"])
                head = fh.read(4)
                if len(head) < 4:
                    continue
                (length,) = struct.unpack("<I", head)
                out.append((name, fh.read(length)))
    return out


def main(argv=None) -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--fixtures", default=os.path.join(ROOT, "tests", "fixtures", "misp"),
                        help="committed message set the measurement is recorded from")
    parser.add_argument("--pack", default=None,
                        help="score the larger generated corpus instead, when data/pack exists")
    parser.add_argument("--limit", type=int, default=50)
    parser.add_argument("--require", action="store_true",
                        help="fail when PyMISP is not installed instead of skipping")
    parser.add_argument("--write", action="store_true",
                        help="record the measurement in eval/results/misp_export.json")
    parser.add_argument("--out", default=os.path.join(ROOT, "eval", "results", "misp_export.json"))
    args = parser.parse_args(argv)

    try:
        from pymisp import MISPEvent
        import pymisp
    except ImportError as exc:
        if args.require:
            print("PyMISP is not installed, so nothing was measured: %s" % exc)
            return 2
        # 77 is the runner's skip code: a guard that could not run is not a guard that
        # passed, and the dependency is named so the runner can tell an honest skip (this
        # box has no PyMISP and no install would give it one) from a dark guard (a CI job
        # that installs PyMISP and the check did not run).
        print("skip: pymisp  PyMISP is not installed, so the MISP export check did not run")
        return 77

    matrix = json.load(open(os.path.join(os.path.dirname(pymisp.__file__), "data", "describeTypes.json"),
                            encoding="utf-8"))["result"]["category_type_mappings"]
    if args.pack:
        messages = sample_messages(args.pack, args.limit)
        measured_against = "data/pack"
        if not messages:
            print("no corpus messages found under %s; the check did not run" % args.pack)
            return 2
    else:
        messages = fixture_messages(args.fixtures)
        measured_against = "tests/fixtures/misp"
        if not messages:
            print("no committed messages found under %s; the check did not run" % args.fixtures)
            return 2

    events = attributes = 0
    failures: list[str] = []
    for name, raw in messages:
        analysis = analyze_bytes(raw, name)
        event = misp.to_misp(analysis)["Event"]
        missing = [key for key in REQUIRED_EVENT_KEYS if key not in event]
        if missing:
            failures.append("%s: event is missing %s" % (name, ", ".join(missing)))
            continue
        try:
            # PyMISP takes keyword arguments, and unwraps an {'Event': ...}
            # envelope itself, which is the shape MISP serves and the shape a
            # reader would paste into their instance.
            parsed = MISPEvent()
            # from_dict pops the keys it reads, so it gets a copy: the dict this
            # script compares against has to survive the parse.
            parsed.from_dict(**{"Event": json.loads(json.dumps(event))})
        except Exception as exc:  # noqa: BLE001 - PyMISP's own exception types
            failures.append("%s: PyMISP could not parse the event: %s" % (name, str(exc).splitlines()[0]))
            continue
        events += 1
        written = event["Attribute"]
        read_back = parsed.attributes
        if len(read_back) != len(written):
            failures.append("%s: wrote %d attributes, PyMISP read back %d" % (name, len(written), len(read_back)))
            continue
        for original, back in zip(written, read_back):
            if (back.type, back.category, back.value) != (original["type"], original["category"], original["value"]):
                failures.append("%s: attribute changed on the round trip: %s" % (name, original["value"]))
                break
            allowed = matrix.get(original["category"], [])
            if original["type"] not in allowed:
                failures.append("%s: MISP does not allow %s in category %s"
                                % (name, original["type"], original["category"]))
                break
            attributes += 1

    measured = {
        "messages": len(messages),
        "messages_from": measured_against,
        "events": events,
        "attributes": attributes,
        "validated_against": "pymisp data/describeTypes.json category_type_mappings",
    }
    print("messages: %d, events PyMISP parsed: %d, attributes round-tripped and type-checked: %d"
          % (len(messages), events, attributes))
    for failure in failures:
        print("  - " + failure)
    if failures:
        return 1
    if args.write:
        os.makedirs(os.path.dirname(args.out), exist_ok=True)
        with open(args.out, "w", encoding="utf-8") as fh:
            json.dump(measured, fh, indent=2, sort_keys=True)
            fh.write("\n")
        print("recorded %s" % os.path.relpath(args.out, ROOT))
        return 0
    if not os.path.exists(args.out):
        print("%s does not exist; run this script with --write" % os.path.relpath(args.out, ROOT))
        return 1
    committed = json.load(open(args.out, encoding="utf-8"))
    if committed != measured:
        print("%s is stale: committed %s, measured %s"
              % (os.path.relpath(args.out, ROOT), json.dumps(committed, sort_keys=True),
                 json.dumps(measured, sort_keys=True)))
        return 1
    print("%s matches the measurement: %d key(s) compared"
          % (os.path.relpath(args.out, ROOT), len(measured)))
    return 0


if __name__ == "__main__":
    sys.exit(main())
