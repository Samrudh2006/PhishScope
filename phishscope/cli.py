"""PhishScope command line interface."""

from __future__ import annotations

import argparse
import csv
import json
import os
import sys
import time

from . import __version__, explain, ingest
from .analyzer import analyze_bytes, analyze_file
from .redact import redact_url
from .report import render_brief, render_json, render_markdown, render_text


def _cmd_explain(args) -> int:
    """Explain one message's verdict, from the analysis that produced it."""
    if args.file == "-":
        data = sys.stdin.buffer.read()
    else:
        with open(args.file, "rb") as handle:
            data = handle.read()
    payload = analyze_bytes(data).to_dict()
    print(explain.explain_analysis(payload))
    return 0


DEMO_NOTE = (
    "This is the demo: one bundled phishing message, the real engine, and nothing to "
    "fetch. Point `phishscope scan` at your own .eml when you have one."
)


def demo_sample() -> str:
    """The bundled message, whether this is a wheel, an sdist or a checkout."""
    try:
        from importlib.resources import files
        return str(files("phishscope").joinpath("demo", "phish-demo.eml"))
    except (ImportError, FileNotFoundError):  # pragma: no cover - very old Python
        return os.path.join(os.path.dirname(os.path.abspath(__file__)), "demo",
                            "phish-demo.eml")


def _cmd_demo(args: argparse.Namespace) -> int:
    """Triage the bundled message, then explain the verdict it produced."""
    sample = demo_sample()
    if not os.path.exists(sample):
        print(f"error: the demo message is missing from this installation ({sample})",
              file=sys.stderr)
        return 2
    print(DEMO_NOTE)
    print(f"message: {sample}\n")
    scan_args = argparse.Namespace(file=sample, stdin=False, format=args.format,
                                   dns=False, report=None, fail_on=None)
    code = _cmd_scan(scan_args)
    if code != 0:
        return code
    payload = analyze_file(sample).to_dict()
    print()
    print(explain.explain_analysis(payload))
    return 0


def _cmd_scan(args: argparse.Namespace) -> int:
    if args.stdin or args.file == "-":
        raw = sys.stdin.buffer.read()
        analysis = analyze_bytes(raw, source="<stdin>", live_dns=args.dns)
    else:
        if not os.path.exists(args.file):
            print(f"error: no such file: {args.file}", file=sys.stderr)
            return 2
        analysis = analyze_file(args.file, live_dns=args.dns)
        with open(args.file, "rb") as handle:
            raw = handle.read()

    if args.format == "json":
        print(render_json(analysis, raw_urls=getattr(args, "include_raw_urls", False)))
    elif args.format == "markdown":
        print(render_markdown(analysis))
    else:
        print(render_text(analysis))

    if args.report:
        with open(args.report, "w", encoding="utf-8") as fh:
            fh.write(render_markdown(analysis))
    if getattr(args, "post", ""):
        # Off unless asked. The report posted is the one --format json prints, so the case
        # holds exactly what the scan produced.
        try:
            revision = ingest.engine_revision(getattr(args, "post_revision", ""))
            alert_id = getattr(args, "post_alert_id", "") or ingest.message_alert_id(raw)
        except ValueError as exc:
            print(f"phishscope: {exc}", file=sys.stderr)
            return 2
        subject = getattr(analysis.parsed, "subject", "") or ""
        label = os.path.basename(args.file) if args.file and args.file != "-" else "<stdin>"
        # The body is the same string --format json prints, redaction included, so what
        # reaches the case queue cannot be more revealing than what was printed.
        code = ingest.deliver(args.post, json.loads(render_json(
            analysis, raw_urls=getattr(args, "include_raw_urls", False))), alert_id=alert_id,
                              revision=revision,
                              title=(subject.strip() or f"PhishScope: {label}")[:200],
                              token_var=getattr(args, "post_token_env", ingest.TOKEN_VAR))
        if code:
            return code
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


def _cmd_cluster(args: argparse.Namespace) -> int:
    """Group a mailbox into campaigns, so one wave is one incident.

    The grouping is computed from these messages and nothing else: the same
    arguments give the same campaigns, and two different mailboxes give
    different ones. Nothing is fetched, and no campaign list ships with the
    tool.
    """
    from . import campaign as campaign_mod

    paths: list[str] = []
    for target in args.paths:
        if os.path.isdir(target):
            paths.extend(_iter_eml(target))
        elif os.path.isfile(target):
            paths.append(target)
        else:
            print(f"error: no such file or directory: {target}", file=sys.stderr)
            return 2
    if not paths:
        print("error: no .eml files in the paths given", file=sys.stderr)
        return 2

    items = []
    for path in paths:
        analysis = analyze_file(path)
        items.append(
            {
                "id": path,
                "keys": campaign_mod.keys(analysis),
                "score": analysis.score,
                "verdict": analysis.verdict,
                "subject": analysis.parsed.subject,
                "sender": analysis.parsed.from_domain,
            }
        )

    campaigns = campaign_mod.cluster(items, min_size=args.min_size)
    grouped = sum(c["size"] for c in campaigns)
    multi = [c for c in campaigns if c["size"] > 1]
    in_waves = sum(c["size"] for c in multi)
    by_id = {item["id"]: item for item in items}

    if args.json:
        print(json.dumps(
            {
                "messages": len(items),
                "campaigns": len(campaigns),
                "largest": campaigns[0]["size"] if campaigns else 0,
                "in_multi_message_campaigns": in_waves,
                "campaign_rows": campaigns[: args.limit] if args.limit else campaigns,
            },
            indent=2,
        ))
        return 0

    share = (100.0 * in_waves / len(items)) if items else 0.0
    print(f"campaigns over {len(items)} messages: {len(campaigns)} campaigns, "
          f"largest {campaigns[0]['size'] if campaigns else 0}, "
          f"{in_waves} messages ({share:.1f}%) in a campaign of two or more")
    print()
    header = f"{'campaign':<12} {'size':>4}  {'evidence':<18} {'sender':<26} subject"
    print(header)
    print("-" * len(header))
    shown = campaigns[: args.limit] if args.limit else campaigns
    for row in shown:
        first = by_id.get(row["members"][0], {})
        evidence = ",".join(sorted(row["evidence"])) or "-"
        senders = row["senders"][0] if row["senders"] else "-"
        subject = (first.get("subject") or "(no subject)")[:48]
        print(f"{row['id']:<12} {row['size']:>4}  {evidence:<18} {senders[:26]:<26} {subject}")
    if args.limit and len(campaigns) > args.limit:
        print(f"... {len(campaigns) - args.limit} more campaigns, --limit 0 for all")
    print()
    print(f"grouped {grouped} of {len(items)} messages; "
          f"{len(campaigns) - len(multi)} campaigns are a single message")
    return 0


def _cmd_export(args: argparse.Namespace) -> int:
    """Export one finding as a Sigma rule or a STIX 2.1 bundle.

    The export is validated against the analysis that produced it before
    anything is written: a rule that is well formed but names evidence the
    finding does not have is a rule that will not fire on the thing it came
    from, so it is refused rather than shipped.
    """
    from .export import to_sigma, to_stix, validate_sigma, validate_stix

    if not os.path.exists(args.file):
        print(f"error: no such file: {args.file}", file=sys.stderr)
        return 2
    analysis = analyze_file(args.file)
    if args.format == "sigma":
        payload = to_sigma(analysis)
        problems = validate_sigma(payload, analysis)
    else:
        payload = json.dumps(to_stix(analysis), indent=2)
        problems = validate_stix(json.loads(payload))
    if problems:
        for problem in problems:
            print(f"invalid export: {problem}", file=sys.stderr)
        return 1
    if args.out:
        with open(args.out, "w", encoding="utf-8") as fh:
            fh.write(payload if payload.endswith("\n") else payload + "\n")
        print(f"wrote {args.format} export to {args.out}")
    else:
        print(payload)
    return 0


def _cmd_detectors(args: argparse.Namespace) -> int:
    from .detectors import load_dir, run, validate

    good, bad = load_dir(args.dir)
    for path, problems in bad:
        for problem in problems:
            print(f"invalid detector {path}: {problem}", file=sys.stderr)
    if bad:
        return 1
    if args.validate_only:
        print(f"{len(good)} detector(s) valid in {args.dir}")
        return 0
    if not os.path.exists(args.file):
        print(f"error: no such file: {args.file}", file=sys.stderr)
        return 2
    analysis = analyze_file(args.file)
    matches = run(good, analysis)
    if args.json:
        print(json.dumps({"score": analysis.score, "verdict": analysis.verdict,
                          "matches": matches}, indent=2))
    else:
        print(f"{args.file}: score {analysis.score} ({analysis.verdict}), "
              f"{len(matches)} of {len(good)} detectors matched")
        for match in matches:
            print(f"  + {match['name']} [{match['slug']}] codes={','.join(match['codes_matched'])}")
    return 0


def _cmd_enrich(args: argparse.Namespace) -> int:
    from .enrich import Cache, enrich_analysis

    if not os.path.exists(args.file):
        print(f"error: no such file: {args.file}", file=sys.stderr)
        return 2
    analysis = analyze_file(args.file)
    cache = Cache(args.cache) if args.cache else Cache()
    result = enrich_analysis(analysis, cache=cache, offline=args.offline, limit=args.limit)
    if args.cache:
        cache.save()
    payload = json.dumps(result, indent=2)
    if args.out:
        with open(args.out, "w", encoding="utf-8") as fh:
            fh.write(payload + "\n")
        print(f"wrote enrichment for {result['counts']['domains']} domain(s) to {args.out}")
    else:
        print(payload)
    return 0


def _stream_row(analysis, verdict, source: str, sensor: str) -> dict:
    email = analysis.parsed
    return {
        "ts": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "sensor": sensor,
        "source": source,
        "score": verdict.score,
        "static_score": verdict.static_score,
        "verdict": verdict.verdict,
        "action": verdict.action,
        "adjustment": verdict.adjustment,
        "suppressed": verdict.suppressed,
        "first_seen": verdict.first_seen,
        "from": email.from_address,
        "from_domain": email.from_domain,
        "subject": email.subject,
        "message_id": email.message_id,
        "top_findings": [
            {"code": f.code, "note": f.note, "points": f.points}
            for f in analysis.findings[:3]
        ],
        "baseline": verdict.baseline.to_dict(),
    }


def _cmd_stream(args: argparse.Namespace) -> int:
    from .stream import State, Triage

    state = State.load(args.state, max_domains=args.max_domains, max_senders=args.max_senders) \
        if args.state else State(max_domains=args.max_domains, max_senders=args.max_senders)

    if args.mark_benign:
        record = state.mark_benign(args.mark_benign, args.reason or "", analyst=args.analyst or "")
        if args.state:
            state.save(args.state)
        print(f"suppressing {record['domain']}: {record['reason']}")
        return 0
    if args.unmark:
        removed = state.unmark(args.unmark)
        if args.state:
            state.save(args.state)
        print(("removed suppression for " if removed else "no suppression for ") + args.unmark)
        return 0
    if args.stats:
        print(json.dumps(state.stats(), indent=2))
        return 0

    triage = Triage(state=state, live_dns=args.dns)
    out = open(args.jsonl, "a", encoding="utf-8") if args.jsonl else sys.stdout
    try:
        while True:
            emitted = 0
            for source in args.dir or []:
                # --dir accepts "sensor=path" so one process can read several
                # feeds and keep them apart in the counters and the JSONL.
                if "=" in source and not os.path.exists(source):
                    label, _, source = source.partition("=")
                    sensor = label or args.sensor or "mail"
                else:
                    sensor = args.sensor or os.path.basename(os.path.abspath(source)) or "mail"
                for path in _iter_eml(source):
                    try:
                        stat = os.stat(path)
                    except OSError:
                        continue
                    if state.already_processed(path, stat.st_size, stat.st_mtime):
                        continue
                    with open(path, "rb") as fh:
                        raw = fh.read()
                    analysis, verdict = triage.message(raw, sensor=sensor, source=path)
                    row = _stream_row(analysis, verdict, path, sensor)
                    out.write(json.dumps(row) + "\n")
                    emitted += 1
                    state.mark_processed(path, stat.st_size, stat.st_mtime)
            for feed in args.url_feed or []:
                sensor = f"url-feed:{os.path.basename(feed)}"
                with open(feed, "r", encoding="utf-8") as fh:
                    for line in fh:
                        url = line.strip()
                        if not url or url.startswith("#"):
                            continue
                        key = f"{feed}:{url}"
                        if state.already_processed(key, 0, 0.0):
                            continue
                        feed_row = triage.url(url, sensor=sensor)
                        cleaned, counts = redact_url(feed_row.get("url") or "")
                        if counts["total"]:
                            feed_row["url"] = cleaned
                            feed_row["url_redactions"] = counts
                        out.write(json.dumps(feed_row) + "\n")
                        emitted += 1
                        state.mark_processed(key, 0, 0.0)
            out.flush()
            if args.state:
                state.save(args.state)
            if not args.follow:
                break
            time.sleep(max(args.poll, 0.2))
            if emitted == 0:
                continue
    except KeyboardInterrupt:
        pass
    finally:
        if args.jsonl:
            out.close()
    if args.stats_after:
        print(json.dumps(state.stats(), indent=2), file=sys.stderr)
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
    scan.add_argument("--include-raw-urls", action="store_true",
                      help="write URLs exactly as received; by default the values of credential-named query "
                           "parameters and token-shaped path segments are replaced with [redacted:N chars]")
    scan.add_argument("--post", default="", metavar="URL",
                      help="post the finished analysis to a case queue at this URL (off by default)")
    scan.add_argument("--post-token-env", default=ingest.TOKEN_VAR, metavar="VAR",
                      help="environment variable holding the workspace token (default %(default)s)")
    scan.add_argument("--post-revision", default="", metavar="SHA",
                      help="40-hex commit of the engine that produced this analysis; defaults to "
                           f"{ingest.REVISION_VAR} or the checkout's HEAD")
    scan.set_defaults(func=_cmd_scan)

    expl = sub.add_parser("explain", help="say what a verdict means, in plain language")
    expl.add_argument("file", nargs="?", default="-", help="path to .eml (default: stdin)")
    expl.set_defaults(func=_cmd_explain)

    demo = sub.add_parser("demo", help="triage the bundled message, no arguments needed")
    demo.add_argument("--format", choices=["text", "json", "markdown"], default="text")
    demo.set_defaults(func=_cmd_demo)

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


    st = sub.add_parser("stream", help="triage a live feed: mail directories and URL lists, with rolling per-domain state")
    st.add_argument("--dir", action="append",
                    help="directory to watch for .eml files (repeatable); SENSOR=PATH names the feed")
    st.add_argument("--url-feed", action="append", help="file of URLs, one per line (repeatable)")
    st.add_argument("--sensor", help="sensor name for the mail directories (default: directory name)")
    st.add_argument("--state", help="state file: loaded at start, saved after every pass")
    st.add_argument("--jsonl", help="append findings as JSON lines here (default: stdout)")
    st.add_argument("--follow", action="store_true", help="keep polling instead of running once")
    st.add_argument("--poll", type=float, default=2.0, help="seconds between polls with --follow")
    st.add_argument("--max-domains", type=int, default=50_000, help="bound on per-domain profiles")
    st.add_argument("--max-senders", type=int, default=50_000, help="bound on per-sender profiles")
    st.add_argument("--dns", action="store_true", help="add live SPF/DMARC/MX lookups")
    st.add_argument("--mark-benign", metavar="DOMAIN", help="suppress this domain and exit")
    st.add_argument("--unmark", metavar="DOMAIN", help="remove a suppression and exit")
    st.add_argument("--reason", help="why the domain is benign (required with --mark-benign)")
    st.add_argument("--analyst", help="who made the call (recorded in the suppression)")
    st.add_argument("--stats", action="store_true", help="print state counters and exit")
    st.add_argument("--stats-after", action="store_true", help="print state counters to stderr when the run ends")
    st.set_defaults(func=_cmd_stream)


    ex = sub.add_parser("export", help="export a finding as a Sigma rule or a STIX 2.1 bundle")
    ex.add_argument("file", help="path to the .eml that produced the finding")
    ex.add_argument("--format", choices=["sigma", "stix"], default="sigma")
    ex.add_argument("--out", help="write here instead of stdout")
    ex.set_defaults(func=_cmd_export)


    en = sub.add_parser("enrich", help="registration, certificate and DNS context for the flagged links")
    en.add_argument("file", help="path to the .eml")
    en.add_argument("--out", help="write JSON here instead of stdout")
    en.add_argument("--cache", help="cache file for lookups (24h TTL)")
    en.add_argument("--offline", action="store_true", help="use the cache only, never the network")
    en.add_argument("--limit", type=int, default=5, help="how many flagged domains to look up")
    en.set_defaults(func=_cmd_enrich)


    cl = sub.add_parser("cluster", help="group a mailbox into campaigns, so one wave is one incident")
    cl.add_argument("paths", nargs="+", help=".eml files or directories of them")
    cl.add_argument("--min-size", type=int, default=1, help="hide campaigns smaller than this")
    cl.add_argument("--limit", type=int, default=25, help="campaigns to print, 0 for all")
    cl.add_argument("--json", action="store_true")
    cl.set_defaults(func=_cmd_cluster)

    de = sub.add_parser("detectors", help="run analyst-authored detectors from a directory")
    de.add_argument("--dir", default="rules", help="directory of detector JSON files")
    de.add_argument("--file", help="message to test them against")
    de.add_argument("--validate-only", action="store_true", help="check the directory and exit")
    de.add_argument("--json", action="store_true")
    de.set_defaults(func=_cmd_detectors)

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
