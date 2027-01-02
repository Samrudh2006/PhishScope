#!/usr/bin/env python3
"""Prove every drift check can actually fail, by breaking the field it claims to guard.

A guard that cannot fail is a script that prints OK. Every check in this repository
exists to notice when a generated artefact and the thing that quotes it drift apart,
and none of them is worth anything until it has been shown to reject a broken input.

So: for each generated artefact, alter the number the owning check is supposed to be
reading, run that check, require a non-zero exit, and put the file back. The restore
happens in a finally block and is verified by hash, because a meta-guard that
corrupts the tree when it fails is worse than no meta-guard.

Breaking "the first digit in the file" is not enough: it lands on a timestamp or an
id and proves nothing, which is exactly the false confidence this script exists to
remove. Each case therefore names the field, and a check that does not notice its own
field is reported as a hole.

The hole this is written to catch, found in a sibling repository on the same night: a
check that rebuilt the artefact in memory and validated the rebuild, never reading
the committed file, so a hand-edited export passed every time.

    python3 scripts/check_guards_can_fail.py
    python3 scripts/check_guards_can_fail.py --verbose
"""

from __future__ import annotations

import argparse
import csv
import hashlib
import importlib.util
import io
import json
import os
import re
import subprocess
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

# (artefact, the check that owns it, what to break). Paths are tried in order and the
# first one that exists is used, so a renamed field fails loudly here rather than
# silently weakening the case.
CASES = [
    # A drawn chart states numbers nothing else reads: the caption names the result file, but the
    # picture itself is only checked by comparing it with what its script draws. A chart edited to
    # a number the result files do not produce is the fault that check exists to refuse, and this
    # case is what makes the check a guard rather than a script that prints ok.
    #
    # The number is derived, not pinned. This case used to name "1.56 ms" as a literal, and the
    # night someone re-measured the engine the chart said 1.57 ms instead: the mutation matched
    # nothing, the case skipped, and the guard it was written to prove was reported as unproven -
    # a red that reappears after every re-measure. A case that pins today's measurement expires
    # with it. So the text to break is what the result file currently says, formatted the way the
    # chart formats it, and the replacement is a number that file does not produce.
    ("docs/img/chart-cost.svg", ["scripts/build_landing_charts.py", "--check"],
     {"drawn": ("eval/results/engine_speed.json", "held_out.median_ms")}),
    # check_misp_export needs pymisp. Where it is installed the guard runs, so it gets a case: a
    # count in the committed record that the corpus does not produce is the drift it exists to
    # refuse. Where it is absent the case is skipped and the conditional declaration in
    # check_all.json holds instead. A declaration that says "this cannot run because X is missing"
    # is only true in an environment where X really is missing, so that is checked against the
    # environment rather than trusted.
    ("eval/results/misp_export.json", ["scripts/check_misp_export.py", "--require"],
     ["events", "attributes"], "pymisp"),
    ("eval/results/metrics.json", ["scripts/check_page.py"],
     ["test_pooled.precision", "test_pooled.recall"]),
    ("eval/results/cross_corpus.json", ["scripts/check_page.py"],
     ["pot_to_nazario.test_auc", "nazario_to_pot.test_auc"]),
    ("eval/results/cross_corpus.json", ["scripts/check_page.py"],
     ["pot_to_nazario.bootstrap.auc.0", "nazario_to_pot.bootstrap.auc.0"]),
    ("eval/results/calibration.json", ["scripts/check_page.py"],
     ["pot_to_nazario.recall_at_fpr_1pct"]),
    ("eval/results/test_count.json", ["scripts/check_page.py"], ["count"]),
    ("eval/results/engine_speed.json", ["scripts/check_page.py"], ["median_ms", "p95_ms"]),
    ("eval/results/engine_speed.json", ["scripts/check_page.py"], ["held_out.p95_ms"]),
    ("eval/results/per_source_test.csv", ["scripts/check_page.py"], "csv:phishing_pot:recall"),
    # The interval is a measurement, so it gets its own case: a check that read only the
    # point estimate would let the page quote an interval nothing produces.
    ("eval/results/per_source_test.csv", ["scripts/check_page.py"], "csv:nazario_2005:recall_ci_low"),
    ("eval/results/per_source_test.csv", ["scripts/check_readme_claims.py"], "csv:nazario_2005:recall"),
    ("eval/results/campaigns.json", ["scripts/check_readme_claims.py"],
     ["phishing_pot.campaigns", "gate_pack.campaigns"]),
    ("eval/results/dom_templates.json", ["scripts/check_readme_claims.py"],
     ["template_only.tp", "engine_only.tp", "bank_templates"]),
    ("eval/results/gate_pack.json", ["-m", "pytest", "-q", "tests/test_precision_gate.py"],
     ["recall"]),
    ("eval/results/weight_floors.json", ["scripts/check_weight_table.py"],
     ["variants.drop_negatives.test.precision", "variants.sign_lock.test.precision"]),
    ("phishscope/weights.json", ["-m", "pytest", "-q", "tests/test_shipped_threshold.py"],
     ["thresholds.malicious"]),
    # A link a reader needs, removed from the top bar: the case changes the label in the markup
    # and the guard must refuse the page that lost it.
    ("docs/index.html", ["scripts/check_nav_links.py"],
     r"insert:@media\(max-width:900px\)\{|  nav a:not(.src){display:none}"),
    # The hero card is a measurement on the page, so it gets a case like any other: change the
    # recorded score and the guard must refuse the card that quotes it.
    ("eval/results/hero_scan.json", ["scripts/check_hero.py"], ["score"]),
    ("docs/ATTACK-MATRIX.md", ["scripts/build_attack_matrix.py", "--check"], "text"),
    # The hosting-rule check: a path the page fetches that the deployed site does not serve. The
    # planted name starts with an underscore, which is exactly the shape GitHub Pages drops.
    ("docs/app.js", ["scripts/check_served_files.py"],
     {"replace": ('fetch("./data/replay.json"', 'fetch("./data/_probe.json"')}),
    # The relay table in docs/EXTERNAL.md is generated from the rewrite measurement, and nothing
    # had ever shown the table's guard can fail: it entered the pipeline tonight.
    ("eval/results/relay_rewrite.json", ["scripts/render_relay_table.py", "--check"],
     ["by_label.ham.before.flagged", "by_label.phishing.after.tp"]),
    # A stamped hash that no longer describes the page, and a page edited without the
    # stamp: the first is a hand edit, the second is the ordering failure the pairing
    # rule exists to refuse.
    ("docs/build.json", ["scripts/check_page_stamp.py"], ["files.docs/index.html"]),
    ("docs/index.html", ["scripts/check_page_stamp.py"], "text"),
    # The defect the reader check exists for: the page's script reads a key the record does not
    # carry, so it renders "generated undefined" while every byte-level check passes.
    ("docs/index.html", ["scripts/check_build_reader.py"],
     {"replace": ("var when = b.generated || 'a time the record does not state';",
                  "var when = b.stamped_at;")}),
    ("docs/facts.html", ["scripts/build_facts.py", "--check"], "text"),
    ("docs/FALSE-POSITIVES.md", ["scripts/build_flag_fps.py", "--check"], "text"),
    # The harness's own branch: a guard declared as never having failed while a case for it
    # exists. That is the drift the coverage report exists to name, and it is the one branch of
    # this file a normal run cannot reach - a clean run has no such declaration.
    ("scripts/check_all.json", ["scripts/check_guards_can_fail.py", "--coverage"],
     {"replace": ('"check_misp_export",', '"check_misp_export",\n    "check_asset_versions",')}),
    # The other branch the coverage report gained: a reason naming a dependency the guard does
    # not mention. A declaration whose reason is a sentence nobody checks is the fault this
    # branch exists for, so a false reason has to be red.
    ("scripts/check_all.json", ["scripts/check_guards_can_fail.py", "--coverage"],
     {"replace": ('"value": "pymisp"', '"value": "openpyxl"')}),
    # And the other half of the module branch: a dependency the guard does mention but which is
    # importable here, so "it is missing" cannot be the reason it has no case.
    ("scripts/check_all.json", ["scripts/check_guards_can_fail.py", "--coverage"],
     {"replace": ('"value": "pymisp"', '"value": "json"')}),
    # The shipped copy has to import on its own: the same fault that broke the live demo, made
    # by pointing one shipped module at another that is not shipped.
    ("docs/engine/eml.py", ["scripts/check_engine_imports.py"],
     {"replace": ("from .params import EXTRACTION", "from .paramz import EXTRACTION")}),
    # The console's DOM contract: renaming an id the scripts reach for breaks a control without
    # breaking the page.
    ("docs/console.html", ["scripts/check_console_dom.py"],
     {"replace": ('id="engineLabel"', 'id="engineLabelRenamed"')}),
    # The runtime preloads: bumping the version in one place and not the other leaves the page
    # preloading a file nothing loads, which costs the cold start and says nothing.
    # The hero picture: dropping the WebP source is what a reader would feel as the old weight
    # coming back, and it cannot be planted in the served page.
    # The comparison table: a number edited away from the result file it names is exactly the
    # drift the check exists to refuse.
    ("docs/COMPARISON.md", ["scripts/build_comparison.py", "--check"],
     {"replace": ("| 0.9680 |", "| 0.9681 |")}),
    # The deferral that unblocks a two-commit page landing must not blind the guard to the file
    # it is actually for: a page left unstaged while the record is deferred still has to be red.
    ("docs/index.html", ["scripts/check_staged.py", "--intends-all", "--defer", "docs/build.json"],
     "text"),
    # The other way that page goes stale: not a hand edit, but a baseline record measured on a
    # corpus the checkout no longer has. One leading zero on the recorded fingerprint is enough,
    # and it does not hardcode the value, so a repack does not silently disable the case.
    ("eval/results/baseline_tfidf.json", ["scripts/build_comparison.py", "--check"],
     {"replace": ('"corpus_sha256": "', '"corpus_sha256": "0')}),
    # The console speed record: one median moved by a tenth of a millisecond, which is the size of
    # edit a hand correction makes and which must break the ratio that was computed from it.
    ("eval/results/console_scan_speed.json", ["scripts/measure_scan_speed.py", "--check"],
     {"replace": ('"median_ms": 4.2', '"median_ms": 4.3')}),
    ("eval/results/landing_load.json", ["scripts/check_landing_load.py"],
     {"replace": ('"bytes": 57216', '"bytes": 99999')}),
    ("docs/console.html", ["scripts/check_console_preload.py"],
     {"replace": ("pyodide/v0.26.4/full/", "pyodide/v0.26.5/full/")}),
    # A sha citation that loses its repository: the row used to read "past the cap at 9b76669",
    # which resolves to nothing in this checkout.
    ("docs/EXTERNAL.md", ["scripts/check_sha_citations.py"],
     {"replace": ("past the cap at rf-peixoto/phishing_pot@9b76669", "past the cap at 9b76669")}),
    # The engine module list: dropping a module the engine imports is exactly the fault that
    # broke the live demo, and the guard has to be red for it.
    ("docs/engine.js", ["scripts/check_engine_modules.py"],
     {"replace": ('"dom",\n    "params"]', '"dom"]')}),
    # The SBOM guard regenerates the file and diffs it, so the fault is a stale field in it. The
    # declared reason said a dependency was missing; the dependency is installed here and the
    # guard runs, which is what makes a case possible at all.
    ("sbom.cdx.json", ["scripts/build_sbom.py", "--check"],
     {"replace": ('"value": ">=3.10"', '"value": ">=3.9"')}),
    # The console guard reads a record, not a browser: it recomputes the sample with this engine
    # and compares. A verdict the engine does not produce is the fault it claims to catch, so the
    # declared reason ("needs a browser") was wrong about its own subject.
    ("eval/results/console_browser.json", ["scripts/check_console_browser.py"],
     {"replace": ('"verdict": "malicious"', '"verdict": "benign"')}),
    # The three renderers each own one table in docs/EXTERNAL.md, so each case changes a number
    # inside its own table: the red is that renderer noticing, not another renderer reading the
    # same file. The cell is quoted whole so the match is one occurrence.
    ("docs/EXTERNAL.md", ["scripts/render_external_table.py", "--check"],
     {"replace": ("| 3.49% (605) |", "| 3.49% (606) |")}),
    ("docs/EXTERNAL.md", ["scripts/render_slice_table.py", "--check"],
     {"replace": ("| 200 | 193 | 0.965 |", "| 200 | 194 | 0.965 |")}),
    # The number is read out of the table, not pinned: this case used to name "14 of 1,475" and
    # stopped matching the night the relay measurement was re-rendered to 12 - a case that matches
    # nothing proves nothing, and it was one re-measure away from being the only case for this
    # renderer. The pattern takes whatever the row says now and moves its count by one.
    ("docs/EXTERNAL.md", ["scripts/render_relay_table.py", "--check"],
     r"match:^\| as shipped \| (\d+) of 1,475 \|"),
    # auth.py rather than report.py: report and redact are no longer mounted, so their copies are
    # gone and a case that breaks a file the page does not load proves nothing.
    ("docs/engine/auth.py", ["scripts/check_engine_copy.py"], "bytes"),
    # The orphan branch: drop a module from the mount list and its copy becomes a file the console
    # does not load. That is exactly how two files were deleted on 2 January with nothing going red.
    ("docs/engine.js", ["scripts/check_engine_copy.py"],
     {"replace": ('"dom",\n    "params"]', '"dom"]')}),
    # A hand-edited part in the runtime-start record: the stack must stop summing, which is the
    # only thing a script can check about a number measured in a browser.
    ("eval/results/runtime_start.json", ["scripts/check_runtime_start.py"],
     {"replace": ('"after_fetch_ms": 2638', '"after_fetch_ms": 2538')}),
    # The replay capture: one verdict edited in the served file. It is generated from the pack, so
    # an edit is exactly what the freshness check exists to catch, and it names the byte it found.
    # The page's copy of the reasons: one string edited away from the Python map is exactly the
    # drift this file exists to prevent.
    ("docs/data/negative_reasons.json", ["scripts/build_negative_reasons.py", "--check"],
     {"replace": ('"high_risk_link": "each flagged link', '"high_risk_link": "each risky link')}),
    # The console's renderer, not the map: point app.js at a file that does not exist and the page
    # prints no reason for any negative weight, however complete the map is. This is the case that
    # makes "the page reads the generated file" a claim with a red behind it.
    ("docs/app.js", ["scripts/check_console_reasons.py"],
     {"replace": ('./data/negative_reasons.json', './data/negative_reasons_old.json')}),
    # A code carrying a negative weight that the map no longer explains. The served capture has no
    # code that occurs exactly once - every one appears in several items - so the mutation is the
    # map losing an entry instead of the capture gaining one, which is the same state from the
    # other side: a row that prints its number with nothing under it.
    ("docs/data/negative_reasons.json", ["scripts/check_console_reasons.py"],
     {"replace": ('"threat_language": "the urgency', '"threat_phrasing": "the urgency')}),
    # The builder behind the scale record: a record that no longer matches the engine. This is the
    # generator check the runner enumerates, and it needs its own case, not the reader's.
    ("docs/data/score_scale.json", ["scripts/build_score_arithmetic.py", "--check"],
     {"replace": ('"logit_span": 11.0', '"logit_span": 10.0')}),
    # The scale the page prints from: a span that is not the engine's. The console would then
    # explain every score with a bridge no model on disk uses, which is the failure the generated
    # record exists to prevent.
    ("docs/data/score_scale.json", ["scripts/check_score_arithmetic.py"],
     {"replace": ('"logit_span": 11.0', '"logit_span": 10.0')}),
    # The served capture's own arithmetic: one contribution moved in the third decimal, so the
    # stated parts no longer add up to the stated raw. This is the half that reads what is served
    # rather than the engine.
    # A contribution moved by 0.01, not by 0.001: the record publishes the parts rounded to three
    # decimals, so a one-thousandth move is indistinguishable from that rounding and would prove
    # nothing about the check. A hundredth is a disagreement no rounding explains.
    ("docs/data/replay.json", ["scripts/check_score_arithmetic.py"],
     {"replace": ('"contributions_total": 17.486', '"contributions_total": 17.496')}),
    # The stated contributions total moved by 0.05: the column a reader adds then misses it by
    # more than eight two-decimal rows can explain. The same edit also breaks the parts-to-raw sum,
    # so the refusal that matters is the one naming the column gap - the only check of the page's
    # own arithmetic rather than the engine's. A row-level mutation was the first attempt and no
    # row in the capture is uniquely anchored: every note-and-contribution pair appears twice. The
    # harness was right to refuse it - a fault that does not know what it changed is not a fault -
    # so the mutation moves the total instead, which is one string and names itself.
    ("docs/data/replay.json", ["scripts/check_score_arithmetic.py"],
     {"replace": ('"contributions_total": 17.486', '"contributions_total": 17.436')}),
    # The CLI drops the arithmetic block: the numbers are then printed by the page and the report
    # and not by the terminal, which is the gap this check was written for.
    ("phishscope/report.py", ["scripts/check_arithmetic_surfaces.py"],
     {"replace": ('    lines.extend(arithmetic.terminal_lines(analysis))\n', '')}),
    # The browser record's contributions edited alone: the same message then reads with a different
    # number in the console than in the report, the terminal and the served row. The sentence text
    # itself cannot be the mutation - it appears in both panel_text and ticket_line, so the harness
    # would refuse it as ambiguous, which is the right answer to a fault that names two places.
    ("eval/results/console_reasons.json", ["scripts/check_arithmetic_surfaces.py"],
     {"replace": ('"contributions": 17.486', '"contributions": 17.487')}),
    # One cell's F1 moved: the table is a measurement over 24 held-out pairs, and this is the case
    # that fails in a checkout without the cache too, because the rate no longer matches the
    # confusion matrix that is in the record beside it. A mutation of the AUC would only be caught
    # where the cache exists, which is nowhere in CI.
    ("eval/results/transfer_matrix.json", ["scripts/check_transfer_matrix.py"],
     {"replace": ('"f1": 0.878', '"f1": 0.888')}),
    # The browser record's contrast: an ink that is not the stylesheet's, which fails AA. The
    # record is the only evidence the explanation can be read, so it has to reconcile.
    ("eval/results/console_reasons.json", ["scripts/check_console_reasons.py"],
     {"replace": ('"fg": "#6d6045"', '"fg": "#9d9075"')}),
    ("docs/data/replay.json", ["scripts/check_replay_fresh.py"],
     {"replace": ('"counts": {"phishing": 56', '"counts": {"phishing": 55')}),
    # The runner guard's subject is check_all.py's choice of runner, so the mutation is that
    # choice: swap pytest for unittest and the guard has to go red. Nothing in the file's numbers
    # is what it reads.
    ("scripts/check_all.py", ["scripts/check_test_runner.py"],
     {"replace": ('"-m", "pytest", "-q", "-p", "no:cacheprovider"',
                  '"-m", "unittest", "-q", "-p", "no:cacheprovider"')}),
    # A typed figure in the served page's prose: the units guard's whole subject. The page is
    # gated at zero unowned, so one typed number has to be red.
    ("docs/index.html", ["scripts/check_units_have_owners.py"],
     {"replace": ("modern_ham 1.05% &middot; 2 of 191", "modern_ham 3.31% &middot; 2 of 191")}),
    # The ham count beside its rate: the guard now reads the page, so a count that disagrees with
    # the committed row has to be red on the page as well as in the README.
    ("docs/index.html", ["scripts/check_ham_fp_count.py"],
     {"replace": ("modern_ham 1.05% &middot; 2 of 191", "modern_ham 1.05% &middot; 5 of 191")}),
    # The version token is a hash of the file it names, so the mutation is a token that is not
    # that hash. Anchored on the asset, because "?v=" alone matches every asset on the page.
    ("docs/console.html", ["scripts/check_asset_versions.py"],
     {"regex": (r"(app\.js\?v=)[0-9a-f]{8}", r"\g<1>00000000")}),
    # The model file is the thing the published numbers are fitted to, so a change to it has to
    # make the freshness check red - otherwise every number on the page would describe a fit
    # nothing can reproduce.
    ("phishscope/weights.json", ["scripts/check_fit_freshness.py"], ["thresholds.malicious"]),
    # A figure published from a results file: change the value and the renderer's --check has
    # to notice, or figures.json is a second copy of the numbers with nothing tying it back.
    ("results/figures.json", ["scripts/render_figures.py", "--check"], ["figures.0.computed"]),
    # The prose claims that quote a threshold, a promise, or a cross-corpus number are guards
    # too, and each one has to notice when the file it quotes moves.
    ("phishscope/weights.json", ["scripts/check_threshold_claims.py"], ["thresholds.malicious"]),
    ("eval/results/metrics.json", ["scripts/check_metrics_recompute.py"], ["test_pooled.f1"]),
    # The relay table is compared row by row, so this mutation is the one that exposed the old
    # presence check: 13 -> 14 in the exempted row used to be accepted because 14 is also the
    # as-shipped cell above it.
    ("eval/results/relay_rewrite.json", ["scripts/check_relay_numbers.py"],
     ["by_label.ham.after.flagged"]),
    ("eval/results/slice_transfer.json", ["scripts/check_slice_numbers.py"],
     ["excluded_slice.at_line.recall", "packed_slice.at_line.recall"]),
    ("eval/results/external_messages.json", ["scripts/check_external_numbers.py"],
     ["cutoffs.malicious"]),
    # The staged check guards the trap where git's stat cache skips an edit: a tracked file whose
    # content differs from the index has to be reported, and the mutation is exactly that state.
    ("README.md", ["scripts/check_staged.py", "--intends-all"], "text"),
    # Absence checks need an added line rather than a changed one: a page script that calls
    # fetch() is the thing the no-uplink guard refuses, and no edit to an existing line is the
    # same claim.
    ("docs/app.js", ["scripts/check_no_uplink.py"],
     "insert:^\s*\"use strict\";|fetch('https://example.com/collect');"),
    # The provenance chain: a metrics file that records a different weights digest than the
    # model on disk is a set of numbers describing a fit nobody can reproduce.
    ("eval/results/metrics.json", ["scripts/check_fit_freshness.py"], ["fit.weights_digest"]),
    # The predictions file against the engine: a score that is not what the engine produces for
    # that message is the defect this guard exists for, and the first row is as good a row as
    # any for the mutation.
    ("eval/results/predictions_test.csv", ["scripts/check_predictions_match_engine.py"],
     "csvfirst:score"),
    # Timing and cost figures: a page that quotes a speed or a per-link cost has to fail when the
    # measurement behind it moves, or the number is a memory of a run.
    ("eval/results/engine_speed.json", ["scripts/check_engine_speed.py"], ["median_ms"]),
    ("eval/results/url_cost.json", ["scripts/check_url_cost.py"], ["ms_per_link_median"]),
    ("eval/results/ceiling_change.json", ["scripts/check_ceiling_change.py"], ["changed"]),
    # The credit guard refuses a page that names the tool that wrote it, so the mutation is a
    # page that names it.
    ("docs/index.html", ["scripts/check_no_agent_credit.py"],
     "insert:<body|<p>Generated by an AI agent.</p>"),
    # A row that names its source file: the number on the page has to match the file it cites,
    # so the mutation is the page's own figure.
    # Only a table that names its source is checked, so the mutation has to land in one: the
    # threshold row carries `eval/results/metrics.json` in its source cell.
    ("README.md", ["scripts/check_readme_row_numbers.py"],
     r"match:\| \*\*51 \(shipped\)\*\* \| \*\*(\d\.\d+)\*\* \|"),
    # No case for check_svg_claims yet, and the reason is worth recording: it reads figures and
    # SVGs at HEAD by design, because it is also a cross-repo drift detector, so a working-tree
    # mutation cannot reach it. A throwaway repository gets closer but the drawing has to carry
    # the label in the exact shape the guard parses, and a fixture that is close enough to pass
    # the parser but not close enough to be drawn by the real generator proves the fixture, not
    # the guard. That one waits for a fixture taken from the real header.
    # A page that states a number with a unit no generator owns: the guard ratchets how many of
    # those a page may carry, so one more has to tip it over.
    # The cap has slack on purpose - the page carries fewer unowned figures than it is allowed
    # - so the mutation has to exceed it rather than nudge it.
    ("docs/index.html", ["scripts/check_units_have_owners.py"],
     "insert:<body|<p>" + " ".join("%d KB" % n for n in range(40, 52)) + "</p>"),
    # The README describes a committed capture of one live enrich run; change what the capture
    # says and the description has to stop being true.
    # The guard reads the registrar's first segment and the nameserver's domain, so the mutation
    # has to land where it reads: a changed nameserver host changes the domain it compares.
    ("docs/data/enrichment-samples.json", ["scripts/check_enrichment_sample.py"],
     ["domains.0.sources.rdap.nameservers.0"]),
    # A promise is a floor, so the claim fails by going under it rather than over.
    ("phishscope/promise.json", ["scripts/check_promise.py"], ["down:precision_floor"]),
    # The test count the README states, against the suite it describes.
    ("README.md", ["scripts/check_test_count.py"],
     r"match:\*\*(\d+) tests\*\*, CI green"),
]


def _walk(node, path: str):
    for part in path.split("."):
        if isinstance(node, list):
            node = node[int(part)]
        elif isinstance(node, dict):
            if part not in node:
                return None
            node = node[part]
        else:
            return None
    return node


def _set(node, path: str, value) -> None:
    parts = path.split(".")
    for part in parts[:-1]:
        node = node[int(part)] if isinstance(node, list) else node[part]
    last = parts[-1]
    if isinstance(node, list):
        node[int(last)] = value
    else:
        node[last] = value


def _bump(value):
    """Change a number enough that any check reading it must notice.

    A threshold moved by 0.01 does not move the cutoff a check compares against, so
    the break is sized to the value: a rate moves by 0.05, a count or a score by 1.
    """
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return None
    if isinstance(value, int):
        return value + 1
    return round(value + 0.05, 6) if abs(value) < 1 else round(value + 1.0, 6)


def _drawn(value: float) -> str:
    """The label a chart draws for a measurement, in the chart's own format.

    build_landing_charts.cost_chart writes `f"{value:,.0f} ms" if value >= 10 else f"{value:g} ms"`.
    The same rule is repeated here on purpose: if the chart changes how it states a number, this
    case stops finding the text and reports a hole, which is loud, rather than mutating a string
    that means something else.
    """
    return ("%.0f ms" % value) if value >= 10 else ("%g ms" % value)


def _replace_once(text: str, old: str, new: str, pattern: bool = False) -> tuple[str | None, str]:
    """Swap one occurrence, and refuse when the subject is not exactly one occurrence.

    A replace that matches nothing is a mutation that changes nothing, and a replace that
    matches twice mutates whatever came first - which may be something the guard does not read.
    Both have to be loud, or a green run says nothing about the guard.
    """
    if pattern:
        found = list(re.finditer(old, text))
    else:
        found = list(re.finditer(re.escape(old), text))
    if not found:
        return None, "no match for %r" % old
    if len(found) > 1:
        return None, "%r matches %d times; the case does not say which" % (old, len(found))
    match = found[0]
    broken = text[:match.start()] + (match.expand(new) if pattern else new) + text[match.end():]
    line = text.count("\n", 0, match.start()) + 1
    was = match.group(0)
    return broken, "line %d: %r -> %r" % (line, was, broken.split("\n")[line - 1][:80])


def _break(relative: str, spec) -> tuple[str | None, str]:
    """Return the altered file text and a description, or (None, reason)."""
    path = os.path.join(ROOT, relative)
    with open(path, "rb") as handle:
        raw = handle.read()
    if spec == "bytes":
        return raw.decode("utf-8", "surrogateescape") + "\n", "appended a newline"
    text = raw.decode("utf-8")
    if spec == "text":
        match = re.search(r"\d", text)
        if not match:
            return None, "no number in the file"
        index = match.start()
        digit = text[index]
        broken = text[:index] + str((int(digit) + 1) % 10) + text[index + 1:]
        return broken, "digit %s at %d" % (digit, index)
    if isinstance(spec, str) and spec.startswith("csvfirst:"):
        # The first data row, without naming an id: a literal id in a case is a case that breaks
        # when the corpus is rebuilt, and a broken case is worse than no case.
        column = spec.split(":", 1)[1]
        rows = list(csv.DictReader(io.StringIO(text)))
        if not rows or column not in rows[0]:
            return None, "no %s column" % column
        header = list(rows[0].keys())
        current = rows[0][column]
        rows[0][column] = str(_bump(float(current))) if current else current
        buffer = io.StringIO()
        writer = csv.DictWriter(buffer, fieldnames=header)
        writer.writeheader()
        writer.writerows(rows)
        return buffer.getvalue(), "first row %s %r" % (column, current)
    if isinstance(spec, str) and spec.startswith("csv:"):
        _, row_key, column = spec.split(":")
        rows = list(csv.DictReader(io.StringIO(text)))
        header = list(rows[0].keys())
        for row in rows:
            if row.get(header[0]) == row_key:
                current = row[column]
                row[column] = str(_bump(float(current))) if current else current
                buffer = io.StringIO()
                writer = csv.DictWriter(buffer, fieldnames=header)
                writer.writeheader()
                writer.writerows(rows)
                return buffer.getvalue(), "%s.%s" % (row_key, column)
        return None, "no row %s" % row_key
    if isinstance(spec, str) and spec.startswith("match:"):
        # A claim written in prose: the number inside the first group of a named pattern. A
        # mutation aimed at "the first digit in the file" lands on a timestamp and proves
        # nothing, which is the false confidence this whole script exists to remove.
        pattern = spec[len("match:"):]
        match = re.search(pattern, text, re.M)
        if not match:
            return None, "no match for %r" % pattern
        group = match.group(1)
        bumped = _bump(float(group)) if "." in group else int(group) + 1
        broken = text[:match.start(1)] + str(bumped) + text[match.end(1):]
        return broken, "%r %s->%s" % (pattern, group, bumped)
    if isinstance(spec, str) and spec.startswith("insert:"):
        # A guard that checks for the absence of something cannot be broken by changing a line
        # that is already there; it needs a line that was not. The text is inserted after the
        # first line matching the anchor, so the mutation adds exactly the thing the guard
        # refuses and touches nothing else.
        anchor, addition = spec[len("insert:"):].split("|", 1)
        match = re.search(anchor, text, re.M)
        if not match:
            return None, "no line matching %r" % anchor
        end = text.find("\n", match.end())
        end = len(text) if end == -1 else end
        broken = text[:end] + "\n" + addition + text[end:]
        return broken, "inserted %r" % addition[:40]
    if isinstance(spec, dict) and "drawn" in spec:
        # A number the artefact draws from a result file: the text to replace is whatever that
        # file says now, and the replacement is a value it does not produce. Nothing here is a
        # literal, so a re-measure moves the case with the chart instead of expiring it.
        source, dotted = spec["drawn"]
        with open(os.path.join(ROOT, source), encoding="utf-8") as handle:
            value = _walk(json.load(handle), dotted)
        if isinstance(value, bool) or not isinstance(value, (int, float)):
            return None, "%s.%s is not a number" % (source, dotted)
        step = 0.01 if abs(value) < 10 else 1
        old = ">%s<" % _drawn(value)
        new = ">%s<" % _drawn(value + step)
        return _replace_once(text, old, new)
    if isinstance(spec, dict) and "replace" in spec:
        return _replace_once(text, spec["replace"][0], spec["replace"][1])
    if isinstance(spec, dict) and "regex" in spec:
        return _replace_once(text, spec["regex"][0], spec["regex"][1], pattern=True)
    payload = json.loads(text)
    for candidate in spec:
        # A guard that promises a floor is not broken by raising the number above it: the claim
        # has to fail, and a claim about a minimum fails by going under. "down:" names that.
        downward = candidate.startswith("down:")
        path = candidate[len("down:"):] if downward else candidate
        current = _walk(payload, path)
        if downward and isinstance(current, (int, float)) and not isinstance(current, bool):
            bumped = (current - 1) if isinstance(current, int) else round(current - 0.05, 6)
        elif isinstance(current, str) and current:
            # A digest or a fingerprint is a claim too: the freshness chain records which model
            # and which feature set produced a number, so a changed character has to be caught.
            bumped = current[:-1] + ("0" if current[-1] != "0" else "1")
        else:
            bumped = _bump(current)
        if bumped is not None:
            _set(payload, path, bumped)
            return json.dumps(payload, indent=2) + "\n", "%s %r->%r" % (candidate, current, bumped)
    return None, "none of %s holds a number" % ", ".join(spec)


# Cases that need a repository of their own rather than a mutated file here. (command, files to
# commit). The guard runs against the throwaway repo with --repo, so the real index is never
# touched: an index restored wrong leaves a checkout that looks clean and is not.
TEMP_REPO_CASES = [
    # The parity guard's subject is the distance between what CI runs and what the runner runs, so
    # its case is a repository where that distance exists: a workflow naming a check that no
    # runner, guard, test or declaration accounts for.
    # The svg guard reads its artefacts at HEAD, so its case is a repository: a picture that
    # draws 2.5 under a label whose figure says 1.5. The control fixture, drawing 1.5, exits 0 -
    # measured by hand before this case was written, so the red is the staleness and not the
    # fixture's shape.
    (["scripts/check_svg_claims.py", "--repo", "{repo}"], {
        "docs/header.svg": "<svg><g><text>2.5</text><text>OTHER</text></g></svg>\n",
        "results/figures.json": '{"figures":[{"name":"other","value":"1.5"}]}\n',
        "docs/svg-claims.json": '{"docs/header.svg":["other"]}\n',
    }),
    # The cited-sources guard's subject is a citation a reader cannot reach: a page names a
    # result file and the repository does not track it. All three pages it reads are present, so
    # the red comes from the citation rather than from a missing page.
    (["scripts/check_cited_sources.py", "--root", "{repo}"], {
        "docs/index.html": '<a href="eval/results/ghost.json">source</a>\n',
        "README.md": "nothing cited here\n",
        "docs/METHOD.md": "nothing cited here\n",
    }),
    (["scripts/check_ci_parity.py", "--root", "{repo}"], {
        ".github/workflows/ci.yml": (
            "jobs:\n  guards:\n    steps:\n"
            "      - run: python3 scripts/planted_check.py --check\n"),
    }),
    (["scripts/check_no_build_output.py", "--repo", "{repo}"], ["build/lib/phishscope/planted.py"]),
    # The identity guard reads history, so the only mutation that proves it is a commit by
    # somebody else. A throwaway repository can carry one; this checkout cannot.
    # A published page nothing links to. Planting it here would mean publishing it, so the site
    # it is planted in is a throwaway one.
    (["scripts/check_orphan_pages.py", "--repo", "{repo}"],
     ["docs/index.html", "docs/orphan.html"]),
    # A call to action that scrolls the page and runs nothing: the page has to be published for
    # the guard to see it, so it is published in a throwaway site.
    # A README that points at an image the repository does not carry: the page renders with a
    # broken image, which is the failure this guard exists for and which cannot be planted in
    # the real README without shipping it.
    # A published page that points at an asset the repository does not carry: the site serves a
    # broken image, and the asset cannot be removed from the real site to prove it.
    (["scripts/check_assets.py", "--repo", "{repo}"],
     {"docs/index.html": '<html><img src="img/missing.svg"></html>\n'}),
    (["scripts/check_readme_render.py", "--offline", "--repo", "{repo}"],
     {"README.md": "![x](docs/img/missing.svg)\n\n<a href=\"https://example.com\">live</a>\n"}),
    (["scripts/check_landing_cta.py", "--repo", "{repo}"],
     {"docs/index.html": '<html><a href="#top">Try it now</a></html>\n'}),
    (["scripts/check_commit_identity.py", "--repo", "{repo}"], ["README.md"],
     {"GIT_AUTHOR_NAME": "Instinct Agent", "GIT_AUTHOR_EMAIL": "agent@example.invalid"}),
]


def temp_repo(files, identity: dict | None = None) -> str:
    """A git repository with exactly these paths committed, in a temporary directory."""
    import tempfile

    root = tempfile.mkdtemp(prefix="guard-case-")
    subprocess.run(["git", "init", "-q", root], check=True)
    subprocess.run(["git", "-C", root, "config", "user.email", "case@example.invalid"], check=True)
    subprocess.run(["git", "-C", root, "config", "user.name", "case"], check=True)
    contents = files if isinstance(files, dict) else {name: "planted\n" for name in files}
    for relative, content in contents.items():
        full = os.path.join(root, relative)
        os.makedirs(os.path.dirname(full) or root, exist_ok=True)
        with open(full, "w", encoding="utf-8") as handle:
            handle.write(content)
    subprocess.run(["git", "-C", root, "add", "-f", "--"] + list(contents), check=True)
    environment = dict(os.environ)
    environment.update(identity or {})
    subprocess.run(["git", "-C", root, "commit", "-q", "-m", "planted"], check=True,
                   env=environment)
    return root


# Attempts that turned out to prove the guard right rather than wrong. This is the honest
# denominator for the work: a guard that rejects a mutation aimed at something it does not read
# is a guard doing its job, and the fault was in the mutation. Keeping the list makes that a fact
# of the file rather than a memory of a conversation, and it is the number to quote beside the
# coverage line - not as failures, as evidence about the guards.
DROPPED = [
    ("eval/results/metrics.json", "check_promise",
     "raised precision to 1.0167: the promise is a floor, so raising the number satisfies it"),
    ("results/figures.json", "check_svg_claims",
     "changed a value the guard reads at HEAD, not in the working tree"),
    ("README.md", "check_readme_row_numbers",
     "changed the metrics table, which names no source file and is not a row the guard reads"),
    ("docs/index.html", "check_units_have_owners",
     "inserted one unowned figure into a page eleven under a cap of twenty"),
    ("docs/data/enrichment-samples.json", "check_enrichment_sample",
     "changed the registrar's tail; the guard compares only the first segment before the comma"),
    ("docs/EXTERNAL.md", "render_external_table",
     "changed the label column of the table above; the renderer owns the metric table below it"),
    ("README.md", "check_cited_sources",
     "cited a file that does not exist; the guard checks the citations it knows, not every path"),
]


def guards_with_a_case(exercised: set | None = None) -> set:
    """Guard names that a case here, or a test, has been shown to make fail.

    A case in this file runs the guard against a broken artefact and requires a non-zero exit.
    A test counts when it runs the guard's script and asserts a failure, which is the same
    proof reached a different way; a test that only runs the guard and expects success is not
    evidence that the failure branch works.
    """
    covered = set()
    for case in CASES:
        command = case[1]
        # A builder is a guard when it answers --check: the case runs the builder against the
        # artefact, so the builder is what was proven to fail, and counting only check_*.py
        # undercounted the coverage by every builder the suite enumerates.
        checker = "--check" in command
        for part in command:
            base = os.path.basename(part)
            if base.endswith(".py") and (base.startswith("check_") or
                                         (checker and base.startswith(("build_", "render_")))):
                name = base[:-3]
                # A case that skipped - because the artefact is absent, or because the field it
                # names holds no number - has proved nothing, so it does not count as coverage.
                if exercised is None or name in exercised:
                    covered.add(name)
    tests = os.path.join(ROOT, "tests")
    for name in sorted(os.listdir(tests)) if os.path.isdir(tests) else []:
        if not name.endswith(".py"):
            continue
        text = open(os.path.join(tests, name), encoding="utf-8", errors="replace").read()
        if not re.search(r"returncode|pytest\.raises|assert .*== 1|assert code", text):
            continue
        for match in re.finditer(r"scripts/(check_[a-z0-9_]+)\.py", text):
            covered.add(match.group(1))
        for match in re.finditer(r"import (check_[a-z0-9_]+)", text):
            covered.add(match.group(1))
    return covered


def unverifiable_reasons(declared: list, config: dict) -> list:
    """Check each declaration's reason against the thing it names.

    A declaration is a claim, and until now nothing checked it: three of the six reasons in this
    repository were false when they were first read - a guard said to need a browser that reads a
    record, a guard said to need a fixture that needs a repository, and two renderers said to be
    proven by tests that do not exist. A list of reasons nobody verifies reads as honest and
    protects nothing, so every reason has to name something this report can go and look at.
    """
    import importlib.util

    reasons = config.get("no_failure_reasons") or {}
    problems = []
    for name in declared:
        entry = reasons.get(name)
        if not isinstance(entry, dict):
            problems.append("%s is declared with no reason: add one to no_failure_reasons" % name)
            continue
        why = str(entry.get("why") or "").strip()
        if len(why) < 20:
            problems.append("%s has a reason too short to say anything: %r" % (name, why))
        needs = entry.get("needs") or {}
        kind, value = needs.get("kind"), str(needs.get("value") or "")
        if kind == "test":
            path = os.path.join(ROOT, value)
            if not os.path.exists(path):
                problems.append("%s says %s drives it, and there is no such file" % (name, value))
            elif name not in open(path, encoding="utf-8", errors="replace").read():
                problems.append("%s says %s drives it, and that file never names it" % (name, value))
        elif kind == "module":
            source = os.path.join(ROOT, "scripts", name + ".py")
            text = open(source, encoding="utf-8", errors="replace").read() if os.path.exists(source) else ""
            if value not in text:
                problems.append("%s names %r as the missing dependency and its own source never "
                                "mentions it" % (name, value))
            elif importlib.util.find_spec(value) is not None:
                problems.append("%s is declared unable to run without %r, and %r is importable "
                                "here - the reason is not why it has no case"
                                % (name, value, value))
        else:
            problems.append("%s declares needs.kind %r, which this report cannot verify; use "
                            "test or module" % (name, kind))
    return problems


def effective_declarations(config, find_spec=None):
    """Which "no failure case" declarations are in force in this environment, and why.

    A declaration that says a guard cannot run because dependency X is missing is only true where
    X really is missing. So the environment decides: where X is present the declaration is not in
    force and the guard must be covered by a case that ran; where X is absent the declaration holds
    and its case is skipped. The same config therefore reads correctly on a box that has the
    dependency and in a build that does not, which is the fault this replaces - a declaration that
    was true in the build and false everywhere else.
    """
    find = find_spec or importlib.util.find_spec
    declared_all = sorted(config.get("no_failure_case") or [])
    conditional = config.get("no_failure_case_conditional") or {}
    in_force = {name for name, entry in conditional.items()
                if find(str(entry.get("requires") or "")) is None}
    return declared_all, conditional, in_force


def coverage_report(exercised: set | None = None) -> int:
    """Which guards have never been shown to fail, against the list in check_all.json.

    A guard that has only ever passed has not had its failure path executed, and nobody knows
    whether the path it prints on failure works. The list is self-liquidating: a guard that
    gains a case has to leave it in the same commit, and a guard that appears without one fails
    here, so the number can only shrink.
    """
    sys.path.insert(0, os.path.join(ROOT, "scripts"))
    import check_all  # noqa: E402  - the runner enumerates the guards

    every = {os.path.basename(path)[:-3] for path, _extra in check_all.guards()}
    covered = guards_with_a_case(exercised) | (exercised or set())
    uncovered = sorted(every - covered)
    config = check_all._config() or {}
    declared_all, conditional, in_force = effective_declarations(config)
    for name in conditional:
        if name not in declared_all:
            problems_prefix = ("%s has a conditional declaration and is not in no_failure_case, so "
                               "the environment where its dependency is missing has nothing to "
                               "fall back on" % name)
            config.setdefault("_problems", []).append(problems_prefix)
    declared = [name for name in declared_all if name not in conditional or name in in_force]
    problems = []
    for name in sorted(set(uncovered) - set(declared)):
        problems.append("%s has no case that makes it fail, and is not declared" % name)
    for name in sorted(set(declared) - set(uncovered)):
        problems.append("%s is declared as having no failure case, but one exists now - remove "
                        "it from no_failure_case in the same commit" % name)
    for name in declared:
        if name not in every:
            problems.append("%s is declared but is not a guard" % name)
    problems += config.pop("_problems", [])
    problems += unverifiable_reasons(declared, config)
    # Three outcomes, three counters: proven to fail, declared not proven, and skipped because the
    # dependency the guard needs is absent here. Summing them made the number move with the box
    # rather than with the tree - 66 of 67 here, 65 on a box without pymisp - and a count that
    # changes for a reason that is not the tree is what the rest of today was about.
    skipped_missing = sorted(in_force)
    print("failure cases: %d of %d guard(s) proven to fail; %d declared not proven; %d skipped "
          "for a missing dependency (%s). Only a case that ran counts: a case that skipped proves "
          "as much as a check that never failed. %d attempt(s) are recorded as having proved the "
          "guard right rather than wrong."
          % (len(every & covered), len(every), len(declared), len(skipped_missing),
             ", ".join(skipped_missing) or "none", len(DROPPED)))
    if problems:
        for item in problems:
            print("  " + item)
        return 1
    return 0


def main(argv=None) -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--verbose", action="store_true")
    parser.add_argument("--coverage", action="store_true",
                        help="report the guards that have never been shown to fail")
    args = parser.parse_args(argv)
    if args.coverage:
        return coverage_report()

    checked = 0
    holes: list[str] = []
    exercised: set = set()
    for case in CASES:
        relative, command, spec = case[:3]
        requires = case[3] if len(case) > 3 else None
        if requires and importlib.util.find_spec(requires) is None:
            print("skip %s  %s is not installed here, so this case cannot run; where the "
                  "dependency is missing the conditional declaration in check_all.json is what "
                  "holds the guard" % (relative, requires))
            continue
        path = os.path.join(ROOT, relative)
        if not os.path.exists(path):
            print("skip %s  not present" % relative)
            continue
        with open(path, "rb") as handle:
            original = handle.read()
        before = hashlib.sha256(original).hexdigest()
        broken, what = _break(relative, spec)
        if broken is None:
            print("skip %s  %s" % (relative, what))
            continue
        try:
            with open(path, "w", encoding="utf-8", errors="surrogateescape") as handle:
                handle.write(broken)
            result = subprocess.run([sys.executable] + command, cwd=ROOT, capture_output=True, text=True)
            code = result.returncode
        finally:
            with open(path, "wb") as handle:
                handle.write(original)
        with open(path, "rb") as handle:
            after = hashlib.sha256(handle.read()).hexdigest()
        if after != before:
            print("FAIL %s was not restored; the tree is dirty" % relative, file=sys.stderr)
            return 1
        checked += 1
        # A crash is not a verdict. A guard that raises exits non-zero, which reads exactly like
        # a guard that rejected the artefact - and the difference matters, because the rejection
        # is the thing the case exists to prove. The traceback is the tell.
        crashed = "Traceback (most recent call last)" in (result.stdout or "") + (result.stderr or "")
        if crashed:
            print("FAIL %s crashed instead of rejecting a broken %s; a crash is not a verdict"
                  % (relative, what), file=sys.stderr)
            holes.append(relative)
            continue
        if code != 0:
            checker = "--check" in command
            for part in command:
                base = os.path.basename(part)
                if base.endswith(".py") and (base.startswith("check_") or
                                             (checker and base.startswith(("build_", "render_")))):
                    exercised.add(base[:-3])
        if code == 0:
            holes.append(relative)
            print("FAIL %s: %s accepted a broken %s" % (relative, " ".join(command), what),
                  file=sys.stderr)
        elif args.verbose:
            print("ok   %s rejected by %s (%s)" % (relative, " ".join(command), what))

    # The index holding a blob that is not the bytes on disk: the fault the worktree guard exists
    # for. The worktree bytes are untouched, which is the point, so the fault is planted in the
    # index with hash-object and update-index (git add consults the stat cache per path and skips
    # the file it believes is unchanged) and put back from HEAD afterwards.
    stale_rel = "README.md"
    stale_guard = "scripts/check_worktree_matches_index.py"
    head_blob = subprocess.run(["git", "-C", ROOT, "rev-parse", "HEAD:%s" % stale_rel],
                               capture_output=True, text=True).stdout.strip()
    empty_blob = subprocess.run(["git", "-C", ROOT, "hash-object", "-t", "blob", "--stdin"],
                                input=b"", capture_output=True).stdout.decode().strip()
    planted = subprocess.run(["git", "-C", ROOT, "update-index", "--cacheinfo",
                              "100644,%s,%s" % (empty_blob, stale_rel)],
                             capture_output=True, text=True)
    listed = subprocess.run(["git", "-C", ROOT, "ls-files", "-s", "--", stale_rel],
                            capture_output=True, text=True).stdout.split()
    try:
        if planted.returncode != 0 or not listed or listed[1] != empty_blob:
            print("FAIL the index does not name the stale blob after update-index", file=sys.stderr)
            return 1
        result = subprocess.run([sys.executable, stale_guard], cwd=ROOT, capture_output=True,
                                text=True)
    finally:
        subprocess.run(["git", "-C", ROOT, "update-index", "--cacheinfo",
                        "100644,%s,%s" % (head_blob, stale_rel)], capture_output=True, text=True)
    checked += 1
    if result.returncode == 1 and "drift:" in (result.stdout or "") + (result.stderr or ""):
        exercised.add("check_worktree_matches_index")
        if args.verbose:
            print("ok   %s rejected an index blob that is not the bytes on disk" % stale_rel)
    else:
        holes.append(stale_guard)
        print("FAIL %s exited %d on an index blob that is not the bytes on disk"
              % (stale_guard, result.returncode), file=sys.stderr)

    for case in TEMP_REPO_CASES:
        command, files = case[0], case[1]
        identity = case[2] if len(case) > 2 else None
        root = temp_repo(files, identity)
        try:
            resolved = [part.format(repo=root) for part in command]
            result = subprocess.run([sys.executable] + resolved, cwd=ROOT, capture_output=True,
                                    text=True)
        finally:
            import shutil
            shutil.rmtree(root, ignore_errors=True)
        checked += 1
        name = os.path.basename(command[0])[:-3]
        if "Traceback (most recent call last)" in (result.stdout or "") + (result.stderr or ""):
            print("FAIL %s crashed against a planted repository instead of rejecting it; a crash "
                  "is not a verdict" % command[0], file=sys.stderr)
            holes.append(command[0])
            continue
        if result.returncode == 0:
            holes.append(command[0])
            first = next(iter(files), "nothing")
            print("FAIL %s accepted a repository with %s planted" % (command[0], first),
                  file=sys.stderr)
        else:
            exercised.add(name)
            if args.verbose:
                print("ok   %s rejected a repository with %s planted"
                      % (command[0], next(iter(files), "nothing")))

    if holes:
        print("\n%d of %d artefact checks accepted a broken artefact: the check does not read what "
              "it claims to guard" % (len(holes), checked), file=sys.stderr)
    else:
        print("every generator check rejects a broken artefact: %d of %d checked" % (checked, checked))
    # The case list proves the checks it covers can fail; the coverage line says how many guards
    # that is out of the whole suite, so the gap cannot quietly stop being mentioned.
    coverage = coverage_report(exercised)
    return 1 if (holes or coverage) else 0


if __name__ == "__main__":
    raise SystemExit(main())
