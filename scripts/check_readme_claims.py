#!/usr/bin/env python3
"""The README's campaign and template tables have to match the committed files.

Two tables in the README are typed by hand rather than generated: the campaign
grouping table and the template-family table. Both quote numbers that a
committed measurement owns (`eval/results/campaigns.json` and
`eval/results/dom_templates.json`), so a re-run that changes the measurement and
leaves the table behind would put a stale figure in the first thing a reader
sees. This guard reads the rows out of the README and rebuilds them from the
files.

    python3 scripts/check_readme_claims.py
"""

from __future__ import annotations

import csv
import json
import os
import re
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "scripts"))
sys.path.insert(0, ROOT)


def _readme() -> str:
    with open(os.path.join(ROOT, "README.md"), encoding="utf-8") as fh:
        return fh.read()


def _row(text: str, label: str) -> list[str] | None:
    """The cells of the table row whose first cell starts with ``label``."""
    pattern = re.compile(r"^\|\s*" + re.escape(label) + r"[^|]*\|(.*)\|\s*$", re.MULTILINE)
    match = pattern.search(text)
    if not match:
        return None
    return [cell.strip() for cell in match.group(1).split("|")]


def _int(cell: str) -> int:
    """The leading integer of a cell, so "46 (15.3%)" reads as 46."""
    return int(re.match(r"[-\d,]+", cell.replace("**", "").strip()).group(0).replace(",", ""))


def _pct(cell: str) -> float:
    return float(cell.split("(")[1].split("%")[0])


def main() -> int:
    readme = _readme()
    problems: list[str] = []
    checks = 0

    campaigns_path = os.path.join(ROOT, "eval", "results", "campaigns.json")
    with open(campaigns_path, encoding="utf-8") as fh:
        campaigns = json.load(fh)

    for label, block in (
        ("gate pack (150 phishing + 150 ham", campaigns["gate_pack"]),
        ("phishing_pot, first 6,000", campaigns["phishing_pot"]),
    ):
        cells = _row(readme, label)
        if cells is None:
            problems.append(f"no README row starts with '{label}'")
            continue
        checks += 1
        expected_messages = block["messages"]
        expected_campaigns = block["campaigns"]
        expected_wave = block["in_multi_message_campaigns"]
        expected_share = 100.0 * block["share_in_multi_message_campaigns"]
        expected_largest = block["largest"]
        if _int(cells[0]) != expected_messages:
            problems.append(f"{label}: messages {cells[0]} != {expected_messages}")
        if _int(cells[1]) != expected_campaigns:
            problems.append(f"{label}: campaigns {cells[1]} != {expected_campaigns}")
        if _int(cells[2]) != expected_wave:
            problems.append(f"{label}: messages in a wave {cells[2]} != {expected_wave}")
        if abs(_pct(cells[2]) - expected_share) > 0.05:
            problems.append(f"{label}: wave share {_pct(cells[2])} != {expected_share:.1f}")
        if _int(cells[3]) != expected_largest:
            problems.append(f"{label}: largest {cells[3]} != {expected_largest}")

    dom_path = os.path.join(ROOT, "eval", "results", "dom_templates.json")
    with open(dom_path, encoding="utf-8") as fh:
        dom = json.load(fh)
    for label, key in (
        ("template similarity alone", "template_only"),
        ("the engine alone", "engine_only"),
        ("engine or template", "engine_or_template"),
    ):
        cells = _row(readme, label)
        if cells is None:
            problems.append(f"no README row starts with '{label}'")
            continue
        checks += 1
        block = dom[key]
        want = [f"{block['precision']:.3f}", f"{block['recall']:.3f}",
                str(block["tp"]), str(block["fp"]), str(block["fn"])]
        for index, (got, expect) in enumerate(zip(cells, want)):
            if got.replace("**", "") != expect:
                problems.append(f"{label}: column {index + 1} reads {got}, measured {expect}")

    # The console-cost sentence quotes four numbers from the timing the analyser records.
    speed_path = os.path.join(ROOT, "eval", "results", "engine_speed.json")
    if not os.path.exists(speed_path):
        problems.append("eval/results/engine_speed.json is missing: run scripts/check_engine_speed.py")
    else:
        with open(speed_path, encoding="utf-8") as fh:
            speed = json.load(fh)
        # One formatter, imported from the generator that writes these cells. Building the
        # expected string with an f-string here meant this guard wanted "8.0 ms" while the
        # generator wrote "8 ms" - two answers to the same question, which is the fifth
        # guard/generator disagreement about a string rather than a value tonight.
        from published_numbers import FORMATS as NUM
        for want, what in ((f"{speed['n']} real messages", "the number of timed messages"),
                           ("median of " + NUM["ms2"](speed["median_ms"]), "the median cost"),
                           ("p95 " + NUM["ms2"](speed["p95_ms"]), "the p95 cost"),
                           ("slowest " + NUM["ms1"](speed["max_ms"]), "the slowest message"),
                           (f"{speed['held_out']['n']:,} messages the metrics are quoted on", "the held-out population"),
                           ("median is " + NUM["ms2"](speed["held_out"]["median_ms"]), "the held-out median"),
                           ("95th percentile is " + NUM["ms2"](speed["held_out"]["p95_ms"]), "the held-out p95"),
                           ("99th is " + NUM["ms2"](speed["held_out"]["p99_ms"]), "the held-out p99")):
            checks += 1
            if want not in readme:
                problems.append(f"README does not carry {what}: expected '{want}'")

    # The per-link cost and the body cap are a limit of the tool, so they are guarded like
    # one: the cap is read from the engine, not typed here or on the page.
    url_cost_path = os.path.join(ROOT, "eval", "results", "url_cost.json")
    if not os.path.exists(url_cost_path):
        problems.append("eval/results/url_cost.json is missing: run scripts/check_url_cost.py")
    else:
        with open(url_cost_path, encoding="utf-8") as fh:
            url_cost = json.load(fh)
        from phishscope.eml import MAX_TEXT_CHARS
        checks += 1
        if url_cost["body_cap_chars"] != MAX_TEXT_CHARS:
            problems.append(f"url_cost.json says the body cap is {url_cost['body_cap_chars']}, "
                            f"phishscope.eml says {MAX_TEXT_CHARS}")
        measured = url_cost["body_cap_measured"]
        for want, what in ((f"{url_cost['body_cap_chars']:,} characters per part", "the body cap"),
                           (f"{measured['links_in_message']:,} links", "the expensive message"),
                           (f"{measured['analysed_urls']:,} were analysed", "the links read"),
                           (f"{measured['links_not_read']:,} were never read", "the links not read"),
                           (f"about {url_cost['ms_per_link_median']} ms per link", "the per-link cost")):
            checks += 1
            if want not in readme:
                problems.append(f"README does not carry {what}: expected '{want}'")

    # The cross-corpus table is typed as well, and it carries the argument the whole
    # README makes about the tool's limit: one direction keeps its ranking and loses its
    # operating point, the other loses its ranking. A stale row here would be a stale
    # conclusion, so every cell is rebuilt from cross_corpus.json, intervals included.
    cross_path = os.path.join(ROOT, "eval", "results", "cross_corpus.json")
    with open(cross_path, encoding="utf-8") as fh:
        cross = json.load(fh)
    for label, key in (("phishing_pot → Nazario", "pot_to_nazario"),
                       ("Nazario → phishing_pot", "nazario_to_pot")):
        cells = _row(readme, label)
        if cells is None:
            problems.append(f"no README row starts with '{label}'")
            continue
        block = cross[key]
        checks += 1
        want = [f"{block['test']['precision']:.3f}", f"{block['test']['recall']:.3f}",
                f"{block['test']['f1']:.3f}"]
        for index, (got, expect) in enumerate(zip(cells[:3], want)):
            if got.replace("**", "") != expect:
                problems.append(f"{label}: column {index + 1} reads {got}, measured {expect}")
        checks += 1
        auc_cell = cells[3].replace("**", "")
        interval = block["bootstrap"]["auc"]
        expected_auc = (f"{block['test_auc']:.3f} [{interval[0]:.3f}, {interval[1]:.3f}]")
        if auc_cell != expected_auc:
            problems.append(f"{label}: AUC cell reads {auc_cell!r}, measured {expected_auc!r}")

    # The per-source paragraph is typed by hand and quotes twelve rates from a CSV, with
    # nothing comparing the two: a re-run that moved a slice would leave the README
    # stating the old figure in the first thing a reader sees. The intervals go with the
    # rates, because the smallest slice is the one a reader is most likely to over-read.
    csv_path = os.path.join(ROOT, "eval", "results", "per_source_test.csv")
    with open(csv_path, encoding="utf-8", newline="") as fh:
        sources = {row["source"]: row for row in csv.DictReader(fh)}
    match = re.search(r"\*\*Per-source recall\*\*.*?(?=\n\n)", readme, re.S)
    if not match:
        problems.append("README has no 'Per-source recall' paragraph")
    else:
        paragraph = match.group(0)
        # The list is checked on its own, with a tight window, so the value beside a label
        # is the label's own value and not the same figure quoted again later in the
        # paragraph: a loose window lets a stale number hide behind a correct one.
        listing = paragraph.split("Each of those")[0]
        for label, key in (("phishing_pot", "phishing_pot"), ("Nazario #0", "nazario_0"),
                           ("#1", "nazario_1"), ("#2", "nazario_2"), ("#3", "nazario_3"),
                           ("2005", "nazario_2005")):
            checks += 1
            want = f"{float(sources[key]['recall']):.3f}"
            if not re.search(re.escape(label) + r"(?![\w])\s*" + re.escape(want), listing):
                problems.append(f"per-source paragraph does not state {label} {want}")
        for label, key in (("easy_ham_2", "spamassassin_easy_ham_2"),
                           ("easy_ham", "spamassassin_easy_ham"),
                           ("modern_ham", "modern_ham"),
                           ("hard_ham", "spamassassin_hard_ham")):
            checks += 1
            value = 100 * float(sources[key]["fp_rate"])
            allowed = {f"{value:.1f}%", f"{value:.2f}%",
                       f"{value:.2f}".rstrip("0").rstrip(".") + "%"}
            found = re.search(re.escape(label) + r"(?![\w]).{0,40}?(\d+(?:\.\d+)?%)", paragraph)
            if not found or found.group(1) not in allowed:
                problems.append(f"per-source paragraph reads {label} "
                                f"{found.group(1) if found else None}, measured one of {sorted(allowed)}")
        smallest = sources["nazario_2005"]
        checks += 1
        if f"nazario_2005's {float(smallest['recall']):.3f}" not in paragraph:
            problems.append(f"the paragraph's discussion of the smallest slice does not state "
                            f"recall {float(smallest['recall']):.3f}")
        for want in (f"{float(smallest['recall_ci_low']):.3f}",
                     f"{float(smallest['recall_ci_high']):.3f}",
                     f"{int(smallest['n'])} messages"):
            checks += 1
            if want not in paragraph:
                problems.append(f"per-source paragraph does not state nazario_2005's {want}")
        hardest = sources["spamassassin_hard_ham"]
        for want in (f"{100 * float(hardest['fp_rate_ci_low']):.1f}%",
                     f"{100 * float(hardest['fp_rate_ci_high']):.1f}%"):
            checks += 1
            if want not in paragraph:
                problems.append(f"per-source paragraph does not state hard_ham's interval {want}")

    # the limits section quotes the same two measurements in prose
    pot = campaigns["phishing_pot"]
    ham = campaigns["gate_pack"]["ham_only"]
    prose = [
        (f"{pot['single_message_campaigns']:,} of the {pot['messages']:,} phishing_pot messages", "campaign-of-one count"),
        (f"{ham['in_multi_message_campaigns']} of {ham['messages']}", "ham list-thread count"),
        (f"{campaigns['gate_pack']['campaigns_holding_more_than_one_label']} of {campaigns['gate_pack']['campaigns']:,}", "over-merge count"),
    ]
    for phrase, what in prose:
        checks += 1
        if phrase not in readme:
            problems.append(f"README does not carry the measured {what}: expected '{phrase}'")

    if problems:
        for problem in problems:
            print(f"FAIL {problem}")
        print(f"{len(problems)} README figure(s) do not match the committed measurement")
        return 1
    print(f"ok {checks} README figures match eval/results/campaigns.json, dom_templates.json "
          f"and per_source_test.csv")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
