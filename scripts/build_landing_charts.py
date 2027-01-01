#!/usr/bin/env python3
"""Draw the landing page's charts from the committed result files.

Every figure on the page has to be a real measurement, and a picture is a figure: these are
generated, never hand-drawn, so a number cannot drift away from the file that owns it. Each
chart's caption on the page names the file it came from, and scripts/check_landing_figures.py
fails if a chart is missing, if a caption's number stops matching its file, or if a section is
left without one.

    python3 scripts/build_landing_charts.py

Writes docs/img/chart-*.svg. One hue (#E2542B) with ink (#141826) and a muted grey, on the
page's cream ground, so the charts belong to the page rather than to a charting library.
"""

from __future__ import annotations

import csv
import json
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
OUT = os.path.join(ROOT, "docs", "img")
sys.path.insert(0, ROOT)
try:
    from phishscope.atomic_io import write_text
except ImportError:  # run from scripts/ with the package not yet on the path
    import os as _os, sys as _sys
    _sys.path.insert(0, _os.path.dirname(_os.path.dirname(_os.path.abspath(__file__))))
    from phishscope.atomic_io import write_text

INK = "#141826"
ACCENT = "#E2542B"
MUTED = "#6B6B70"
RULE = "#DCD6C8"
GROUND = "#FFFFFF"

FONT = "'JetBrains Mono',ui-monospace,Menlo,monospace"
SANS = "'Archivo',system-ui,-apple-system,'Segoe UI',sans-serif"


def load(path: str):
    with open(os.path.join(ROOT, path), encoding="utf-8") as fh:
        return json.load(fh)


def svg(width: int, height: int, body: str) -> str:
    return (f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {width} {height}" '
            f'width="{width}" height="{height}" role="img">\n'
            f'  <rect width="{width}" height="{height}" fill="{GROUND}"/>\n{body}</svg>\n')


def text(x, y, value, size=12, fill=INK, anchor="start", family=FONT, weight="400"):
    return (f'  <text x="{x}" y="{y}" font-family="{family}" font-size="{size}" fill="{fill}" '
            f'text-anchor="{anchor}" font-weight="{weight}">{value}</text>\n')


def per_source_chart() -> str:
    """Recall by corpus, with the Wilson interval drawn as a whisker."""
    data = load("eval/results/per_source.json")
    # Ham corpora have no positives, so their recall is a structural zero; drawing it beside a
    # phishing corpus's recall would invite the wrong comparison. Only corpora with positives.
    rows = [(name, row) for name, row in data.items()
            if row.get("recall") is not None and row.get("positives")]
    rows.sort(key=lambda item: item[1]["recall"])
    width, height = 720, 40 + 30 * len(rows)
    left, right = 210, 660
    body = text(left, 22, "RECALL BY CORPUS, WITH THE 95% WILSON INTERVAL", 11, MUTED)
    for i, (name, row) in enumerate(rows):
        y = 44 + i * 30
        lo = row.get("recall_ci_low") or row["recall"]
        hi = row.get("recall_ci_high") or row["recall"]
        x0, x1 = left + (right - left) * lo, left + (right - left) * hi
        xm = left + (right - left) * row["recall"]
        body += text(left - 10, y + 4, name.replace("nazario_", "Nazario "), 10.5, INK, "end")
        body += f'  <line x1="{x0:.1f}" y1="{y}" x2="{x1:.1f}" y2="{y}" stroke="{MUTED}" stroke-width="1"/>\n'
        body += f'  <circle cx="{xm:.1f}" cy="{y}" r="4" fill="{ACCENT}"/>\n'
        body += text(x1 + 8, y + 4, f'{row["recall"]:.3f}', 11, INK)
    for tick in (0, 0.25, 0.5, 0.75, 1.0):
        x = left + (right - left) * tick
        body += f'  <line x1="{x:.1f}" y1="30" x2="{x:.1f}" y2="{height - 18}" stroke="{RULE}" stroke-width="1"/>\n'
        body += text(x, height - 6, f"{tick:.2f}", 10, MUTED, "middle")
    body += text(left, height - 6, "", 10, MUTED)
    return svg(width, height, body)


def score_histogram() -> str:
    """Where ham and phishing actually score, at the shipped cutoff."""
    with open(os.path.join(ROOT, "eval/results/predictions_test.csv"), newline="", encoding="utf-8") as fh:
        rows = list(csv.DictReader(fh))
    cutoff = 50
    buckets = 20
    ham = [0] * buckets
    phish = [0] * buckets
    for row in rows:
        index = min(buckets - 1, int(row["score"]) * buckets // 100)
        (phish if row["label"] == "phishing" else ham)[index] += 1
    peak = max(max(ham), max(phish))
    width, height = 720, 320
    left, right, top, bottom = 48, 700, 28, 240
    body = text(left, 18, "SCORE DISTRIBUTION, MESSAGES PER 5-POINT BUCKET", 11, MUTED)
    for i in range(buckets):
        x = left + (right - left) * i / buckets
        w = (right - left) / buckets - 2
        hp = (top + (bottom - top) / 2 - 6) - (phish[i] / peak) * 90
        hh = (top + (bottom - top) / 2 + 6)
        body += f'  <rect x="{x:.1f}" y="{hp:.1f}" width="{w:.1f}" height="{top + (bottom - top) / 2 - 6 - hp:.1f}" fill="{ACCENT}" opacity="0.85"/>\n'
        body += f'  <rect x="{x:.1f}" y="{hh:.1f}" width="{w:.1f}" height="{(ham[i] / peak) * 90:.1f}" fill="{INK}" opacity="0.25"/>\n'
    cx = left + (right - left) * cutoff / 100
    body += f'  <line x1="{cx:.1f}" y1="{top - 6}" x2="{cx:.1f}" y2="{bottom + 12}" stroke="{INK}" stroke-width="1.5" stroke-dasharray="4 3"/>\n'
    body += text(cx + 6, top + 2, f"cutoff {cutoff}", 10, INK)
    body += text(left, bottom + 44, "phishing, above the line", 10, ACCENT)
    body += text(left + 200, bottom + 44, "ham, below the line", 10, MUTED)
    for tick in (0, 25, 50, 75, 100):
        x = left + (right - left) * tick / 100
        body += text(x, bottom + 14, str(tick), 10, MUTED, "middle")
    return svg(width, height, body)


def cross_corpus_chart() -> str:
    """The ranking survives a corpus change; the cutoff does not."""
    metrics = load("eval/results/metrics.json")
    cross = load("eval/results/cross_corpus.json")
    points = [
        ("same corpus", metrics["test_pooled"]["roc_auc"], None),
        ("phishing_pot to Nazario", cross["pot_to_nazario"]["test_auc"],
         tuple(cross["pot_to_nazario"]["bootstrap"]["auc"])),
        ("Nazario to phishing_pot", cross["nazario_to_pot"]["test_auc"],
         tuple(cross["nazario_to_pot"]["bootstrap"]["auc"])),
    ]
    width, height = 720, 170
    left, right = 200, 690
    body = text(left, 22, "ROC AUC, IN CORPUS AND ACROSS CORPORA", 11, MUTED)
    for i, (name, value, band) in enumerate(points):
        y = 50 + i * 36
        body += text(left - 12, y + 4, name, 11, INK, "end")
        body += f'  <line x1="{left}" y1="{y}" x2="{right}" y2="{y}" stroke="{RULE}" stroke-width="1"/>\n'
        x = left + (right - left) * value
        if band:
            body += (f'  <line x1="{left + (right - left) * band[0]:.1f}" y1="{y}" '
                     f'x2="{left + (right - left) * band[1]:.1f}" y2="{y}" stroke="{ACCENT}" '
                     f'stroke-width="6" stroke-linecap="round" opacity="0.25"/>\n')
        body += f'  <circle cx="{x:.1f}" cy="{y}" r="5" fill="{ACCENT}"/>\n'
        if x > right - 60:
            body += text(x - 12, y + 4, f"{value:.3f}", 11, INK, "end")
        else:
            body += text(x + 10, y + 4, f"{value:.3f}", 11, INK)
    for tick in (0.5, 0.75, 1.0):
        x = left + (right - left) * tick
        body += text(x, height - 8, f"{tick:.2f}", 10, MUTED, "middle")
    return svg(width, height, body)


def trade_curve_chart() -> str:
    """What moving the cutoff costs: precision and recall across the sweep, shipped point marked.

    A single operating point invites the question "why there", and the answer is the shape of
    this curve - precision bought in small steps, recall paid in large ones.
    """
    with open(os.path.join(ROOT, "eval/results/sweep_test.csv"), newline="", encoding="utf-8") as fh:
        rows = [{"threshold": int(r["threshold"]), "precision": float(r["precision"]),
                 "recall": float(r["recall"])} for r in csv.DictReader(fh)]
    shipped = load("eval/results/metrics.json")["test_pooled"]["threshold"]
    width, height = 720, 300
    left, right, top, bottom = 56, 700, 34, 236

    def x_of(threshold: int) -> float:
        return left + (right - left) * threshold / 100

    def y_of(value: float) -> float:
        return bottom - (bottom - top) * value

    body = text(left, 20, "PRECISION AND RECALL AS THE CUTOFF MOVES", 11, MUTED)
    for tick in (0.0, 0.25, 0.5, 0.75, 1.0):
        body += f'  <line x1="{left}" y1="{y_of(tick):.1f}" x2="{right}" y2="{y_of(tick):.1f}" stroke="{RULE}"/>\n'
        body += text(left - 8, y_of(tick) + 4, f"{tick:.2f}", 10, MUTED, "end")
    for series, colour, name in (("precision", ACCENT, "precision"), ("recall", INK, "recall")):
        points = " ".join(f"{x_of(r['threshold']):.1f},{y_of(r[series]):.1f}" for r in rows)
        body += f'  <polyline points="{points}" fill="none" stroke="{colour}" stroke-width="2" opacity="0.9"/>\n'
        anchor_row = min(rows, key=lambda r: abs(r["threshold"] - (20 if series == "precision" else 82)))
        dy = -8 if series == "precision" else 16
        body += text(x_of(anchor_row["threshold"]) + 4, y_of(anchor_row[series]) + dy, name, 10, colour)
    sx = x_of(shipped)
    body += f'  <line x1="{sx:.1f}" y1="{top - 6}" x2="{sx:.1f}" y2="{bottom}" stroke="{INK}" stroke-width="1.5" stroke-dasharray="4 3"/>\n'
    body += text(sx - 8, bottom - 10, f"shipped cutoff {shipped}", 10, INK, "end")
    for tick in (0, 25, 50, 75, 100):
        body += text(x_of(tick), bottom + 16, str(tick), 10, MUTED, "middle")
    body += text(left, height - 8, "cutoff", 10, MUTED)
    return svg(width, height, body)


def cost_chart() -> str:
    """What it costs to analyse one message, and what a cold browser load costs."""
    speed = load("eval/results/engine_speed.json")["held_out"]
    browser = load("eval/results/console_browser.json")
    cold = browser["cold_load"].get("analysis_ms") or browser["cold_load"].get("ms")
    rows = [("one message, median", speed["median_ms"]),
            ("one message, p95", speed["p95_ms"]),
            ("first analysis in a browser", cold)]
    width, height = 720, 150
    left, right = 230, 660
    body = text(left, 22, "COST PER ANALYSIS, MILLISECONDS", 11, MUTED)
    peak = max(value for _, value in rows)
    for i, (name, value) in enumerate(rows):
        y = 48 + i * 30
        body += text(left - 12, y + 4, name, 11, INK, "end")
        w = (right - left) * (value / peak)
        body += f'  <rect x="{left}" y="{y - 9}" width="{max(2, w):.1f}" height="16" fill="{ACCENT}" opacity="{0.85 - i * 0.2:.2f}"/>\n'
        body += text(left + max(2, w) + 8, y + 4, f"{value:,.0f} ms" if value >= 10 else f"{value:g} ms", 11, INK)
    return svg(width, height, body)


def pipeline_diagram() -> str:
    """The analysis path, drawn from the modules that implement it.

    A reader comparing tools wants to know what a message actually passes through, and a diagram
    of the real stages answers that better than a paragraph. Each box names the module that does
    the work, so the picture and the code cannot drift apart silently.
    """
    stages = [
        ("parse", "eml.py", "headers unfolded, MIME walked"),
        ("auth", "auth.py", "SPF, DKIM, DMARC as recorded"),
        ("links", "urls.py", "every URL, scored on what it shows"),
        ("attachments", "attachments.py", "magic bytes, macros, archives"),
        ("content", "content.py", "urgency, credential wording"),
        ("score", "scoring.py", "one cutoff, one function"),
        ("ticket", "report.py", "the verdict and its evidence"),
    ]
    width, height = 720, 196
    box_w, box_h, gap = 92, 70, 8
    left, top = 12, 56
    out = text(left, 22, "WHAT A MESSAGE PASSES THROUGH BEFORE IT GETS A NUMBER", 11, MUTED)
    for i, (name, module, what) in enumerate(stages):
        x = left + i * (box_w + gap)
        fill = "#FFFFFF" if i < len(stages) - 1 else "#FFF1EC"
        stroke = RULE if i < len(stages) - 1 else ACCENT
        out += '  <rect x="%d" y="%d" width="%d" height="%d" fill="%s" stroke="%s"/>' % (
            x, top, box_w, box_h, fill, stroke) + chr(10)
        out += text(x + 8, top + 22, name, 11, INK)
        out += text(x + 8, top + 40, module, 9, MUTED)
        if i < len(stages) - 1:
            out += '  <line x1="%d" y1="%d" x2="%d" y2="%d" stroke="%s"/>' % (
                x + box_w, top + box_h // 2, x + box_w + gap, top + box_h // 2, MUTED) + chr(10)
        words, line, rows = what.split(), "", []
        for word in words:
            if len(line) + len(word) + 1 > 16:
                rows.append(line)
                line = word
            else:
                line = (line + " " + word).strip()
        rows.append(line)
        for j, row in enumerate(rows[:3]):
            out += text(x, top + box_h + 16 + j * 12, row, 8.5, MUTED)
    out += text(left, height - 8, "each stage is a module in phishscope/, and every point of the score names the stage it came from", 9, MUTED)
    return svg(width, height, out)


def main(argv=None) -> int:
    import argparse

    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--check", action="store_true",
                        help="draw every chart in memory and compare it with the committed file, "
                             "writing nothing")
    args = parser.parse_args(argv)
    os.makedirs(OUT, exist_ok=True)
    charts = {
        "chart-per-source.svg": per_source_chart,
        "chart-score-histogram.svg": score_histogram,
        "chart-cross-corpus.svg": cross_corpus_chart,
        "chart-trade-curve.svg": trade_curve_chart,
        "chart-cost.svg": cost_chart,
        "chart-pipeline.svg": pipeline_diagram,
    }
    stale = []
    for name, build in charts.items():
        path = os.path.join(OUT, name)
        drawn = build()
        if args.check:
            # The drawn bytes are the claim: a committed chart that no longer equals what this
            # script draws is a picture stating a number the result files have moved past, and
            # nothing else on the page reads it. Compared byte for byte rather than by size or
            # mtime, because a changed number is usually the same length as the old one.
            try:
                with open(path, encoding="utf-8") as handle:
                    on_disk = handle.read()
            except OSError:
                stale.append((name, "is missing"))
                continue
            if on_disk != drawn:
                stale.append((name, "does not match what this script draws"))
                continue
            print(f"ok    docs/img/{name} matches what this script draws")
            continue
        write_text(path, drawn)
        print(f"wrote docs/img/{name} ({os.path.getsize(path)} bytes)")
    if args.check:
        for name, why in stale:
            print("CHART: docs/img/%s %s; run python3 scripts/build_landing_charts.py"
                  % (name, why), file=sys.stderr)
        if stale:
            return 1
        print("charts: %d drawn figure(s) match the committed files byte for byte" % len(charts))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
