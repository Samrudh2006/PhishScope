"""PhishScope command line interface."""

from __future__ import annotations

import argparse
import csv
import json
import os
import sys

from . import __version__
from .analyzer import analyze_bytes, analyze_file
from .report import render_brief, render_json, render_markdown, render_text


def _cmd_scan(args: argparse.Namespace) -> int:
    if args.stdin or args.file == "-":
        raw = sys.stdin.buffer.read()
        analysis = analyze_bytes(raw, source="<stdin>", live_dns=args.dns)
    else:
        if not os.path.exists(args.file):
            print(f"error: no such file: {args.file}", file=sys.stderr)
            return 2
        analysis = analyze_file(args.file, live_dns=args.dns)

    if args.format == "json":
        print(render_json(analysis))
    elif args.format == "markdown":
        print(render_markdown(analysis))
    else:
        print(render_text(analysis))

    if args.report:
        with open(args.report, "w", encoding="utf-8") as fh:
            fh.write(render_markdown(analysis))
    if args.fail_on and analysis.score >= args.fail_on:
        return 1
    return 0


def _iter_eml(directory: str):
    for root, _dirs, files in os.walk(directory):
        for name in sorted(files):
            if name.lower().endswith((".eml", ".msg")):
                yield os.path.join(root, name)


def _cmd_scan_dir(args: argparse.Namespace) -> int:
    paths = list(_iter_eml(args.directory))
    if not paths:
        print(f"error: no .eml files under {args.directory}", file=sys.stderr)
        return 2
    rows = []
    counts = {"malicious": 0, "suspicious": 0, "benign": 0}
    for path in paths:
        analysis = analyze_file(path, live_dns=args.dns)
        counts[analysis.verdict] += 1
        rows.append(
            {
                "file": path,
                "score": analysis.score,
                "verdict": analysis.verdict,
                "from": analysis.parsed.from_address,
                "subject": analysis.parsed.subject,
                "top_finding": analysis.findings[0].note if analysis.findings else "",
            }
        )
        if args.verbose:
            print(render_brief(analysis))

    rows.sort(key=lambda r: -r["score"])
    if args.out:
        with open(args.out, "w", encoding="utf-8", newline="") as fh:
            writer = csv.DictWriter(fh, fieldnames=list(rows[0].keys()))
            writer.writeheader()
            writer.writerows(rows)
        print(f"wrote {len(rows)} rows to {args.out}")
    print(f"scanned {len(rows)} messages: "
          f"{counts['malicious']} malicious, {counts['suspicious']} suspicious, {counts['benign']} benign")
    return 0


def _cmd_eval(args: argparse.Namespace) -> int:
    from .corpus import build_manifest, load_manifest
    from .evaluate import evaluate

    manifest_path = args.manifest or "eval/corpus_manifest.json"
    if not os.path.exists(manifest_path):
        print(f"error: manifest not found: {manifest_path}\nrun: python -m phishscope.cli build-manifest", file=sys.stderr)
        return 2
    records = load_manifest(manifest_path)
    result = evaluate(records, split=args.split, out_dir=args.out_dir, threshold=args.threshold)
    print(result["summary"])
    return 0


def _cmd_build_manifest(args: argparse.Namespace) -> int:
    from .corpus import build_manifest

    manifest = build_manifest(args.data_dir, args.out)
    print(f"wrote {manifest['total']} records to {args.out}")
    for name, stats in manifest["sources"].items():
        print(f"  {name:<24} {stats['kept']:>6} kept  ({stats['seen']} seen, {stats['duplicates']} duplicates)")
    return 0


def _cmd_serve(args: argparse.Namespace) -> int:
    try:
        import uvicorn
    except ImportError:
        print("error: uvicorn is not installed (pip install -r requirements-web.txt)", file=sys.stderr)
        return 2
    uvicorn.run("web.app:app", host=args.host, port=args.port, reload=args.reload)
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="phishscope",
        description="Phishing email triage: header authentication, IOC extraction, risk scoring.",
    )
    parser.add_argument("--version", action="version", version=f"phishscope {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    scan = sub.add_parser("scan", help="triage a single .eml file or stdin")
    scan.add_argument("file", nargs="?", default="-", help="path to .eml (default: stdin)")
    scan.add_argument("--stdin", action="store_true", help="read the message from stdin")
    scan.add_argument("--format", choices=["text", "json", "markdown"], default="text")
    scan.add_argument("--dns", action="store_true", help="add live SPF/DMARC/MX lookups")
    scan.add_argument("--report", help="also write a markdown analyst report here")
    scan.add_argument("--fail-on", type=int, metavar="SCORE", help="exit 1 when the score reaches this value")
    scan.set_defaults(func=_cmd_scan)

    scan_dir = sub.add_parser("scan-dir", help="triage every .eml in a directory")
    scan_dir.add_argument("directory")
    scan_dir.add_argument("--out", help="write a CSV summary here")
    scan_dir.add_argument("--dns", action="store_true")
    scan_dir.add_argument("--verbose", action="store_true")
    scan_dir.set_defaults(func=_cmd_scan_dir)

    ev = sub.add_parser("eval", help="measure the engine against the labelled corpus")
    ev.add_argument("--manifest", help="corpus manifest path")
    ev.add_argument("--split", choices=["dev", "test", "all"], default="test")
    ev.add_argument("--threshold", type=int, default=70, help="score threshold treated as phishing")
    ev.add_argument("--out-dir", default="eval/results")
    ev.set_defaults(func=_cmd_eval)

    build = sub.add_parser("build-manifest", help="rebuild the corpus manifest from local corpora")
    build.add_argument("data_dir", help="directory holding the downloaded corpora")
    build.add_argument("--out", default="eval/corpus_manifest.json")
    build.set_defaults(func=_cmd_build_manifest)

    serve = sub.add_parser("serve", help="run the web demo")
    serve.add_argument("--host", default="127.0.0.1")
    serve.add_argument("--port", type=int, default=8000)
    serve.add_argument("--reload", action="store_true")
    serve.set_defaults(func=_cmd_serve)
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())
