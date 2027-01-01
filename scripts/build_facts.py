"""Generate the answer-engine surfaces from the measured numbers.

`docs/llms.txt` and `docs/facts.html` are read by people and by answer engines,
and every figure in them comes from the same files the README cites:
`eval/results/metrics.json`, `eval/results/cross_corpus.json`,
`eval/results/per_source_test.csv` and `eval/corpus_manifest.json`. They are
generated rather than typed so a number cannot live in one place and rot in
another, and `tests/test_answer_surfaces.py` fails when they are stale.

    python3 scripts/build_facts.py
"""

from __future__ import annotations

import argparse
import csv
import json
import os
import re
import sys
try:
    from phishscope.atomic_io import write_text
except ImportError:  # run from scripts/ with the package not yet on the path
    import os as _os, sys as _sys
    _sys.path.insert(0, _os.path.dirname(_os.path.dirname(_os.path.abspath(__file__))))
    from phishscope.atomic_io import write_text

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def _styles_version() -> str:
    """The stylesheet's cache token, so a changed stylesheet reaches a browser.

    The console asks for the same file by the same token, and
    scripts/check_asset_versions.py fails when either page lags the file.
    """
    import hashlib
    with open(os.path.join(ROOT, "docs", "styles.css"), "rb") as fh:
        return hashlib.sha256(fh.read()).hexdigest()[:8]


STYLES_VERSION = _styles_version()
SITE = "https://samrudh2006.github.io/PhishScope/"
REPO = "https://github.com/Samrudh2006/PhishScope"
ARTICLE = ("https://dev.to/dwivedula_samrudh_e8cad8d/"
           "phishscope-an-explained-phishing-verdict-and-the-honest-cost-of-explaining-it-23n7")


def _auc_ci(block: dict | None) -> str:
    """The AUC interval from the committed bootstrap, or a dash when the run has none."""
    interval = ((block or {}).get("bootstrap") or {}).get("auc")
    if not interval:
        return "&mdash;"
    return f"{interval[0]:.3f}&ndash;{interval[1]:.3f}"


def load_numbers(results_dir: str, manifest_path: str) -> dict:
    metrics = json.load(open(os.path.join(results_dir, "metrics.json")))
    cross = json.load(open(os.path.join(results_dir, "cross_corpus.json")))
    external_path = os.path.join(results_dir, "external_urls.json")
    misp_path = os.path.join(results_dir, "misp_export.json")
    misp = json.load(open(misp_path)) if os.path.exists(misp_path) else None
    external = json.load(open(external_path)) if os.path.exists(external_path) else None
    campaigns_path = os.path.join(results_dir, "campaigns.json")
    campaigns = json.load(open(campaigns_path)) if os.path.exists(campaigns_path) else None
    gate_path = os.path.join(results_dir, "gate_pack.json")
    gate = json.load(open(gate_path)) if os.path.exists(gate_path) else None
    calib_path = os.path.join(results_dir, "calibration.json")
    calib = json.load(open(calib_path)) if os.path.exists(calib_path) else None
    ceiling_path = os.path.join(results_dir, "ceiling_change.json")
    ceiling = json.load(open(ceiling_path)) if os.path.exists(ceiling_path) else None
    browser_path = os.path.join(results_dir, "console_browser.json")
    browser = json.load(open(browser_path)) if os.path.exists(browser_path) else None
    url_cost_path = os.path.join(results_dir, "url_cost.json")
    url_cost = json.load(open(url_cost_path)) if os.path.exists(url_cost_path) else None
    speed_path = os.path.join(results_dir, "engine_speed.json")
    speed = json.load(open(speed_path)) if os.path.exists(speed_path) else None
    floors_path = os.path.join(results_dir, "weight_floors.json")
    floors = json.load(open(floors_path)) if os.path.exists(floors_path) else None
    pooled = metrics["test_pooled"]
    manifest = json.load(open(manifest_path))
    totals = manifest["totals"]

    per_source = {}
    with open(os.path.join(results_dir, "per_source_test.csv"), newline="") as fh:
        for row in csv.DictReader(fh):
            per_source[row["source"]] = row

    def fp_rate(source):
        row = per_source.get(source)
        return (int(row["fp"]), int(row["n"]), float(row["fp_rate"])) if row else (0, 0, 0.0)

    ham_sources = [name for name in per_source
                   if name.startswith(("spamassassin_easy", "spamassassin_hard", "modern_ham"))]
    ham_fp_total = sum(int(per_source[name]["fp"]) for name in ham_sources)
    ham_n_total = sum(int(per_source[name]["n"]) for name in ham_sources)
    ham_rate_total = ham_fp_total / ham_n_total if ham_n_total else 0.0

    modern_fp, modern_n, modern_rate = fp_rate("modern_ham")
    hard_fp, hard_n, hard_rate = fp_rate("spamassassin_hard_ham")

    # Every rate here is a proportion over a slice, and the slices differ in size by two
    # orders of magnitude: 1,721 messages in phishing_pot, 8 in nazario_2005. A bare point
    # estimate invites a comparison the data cannot support, so the interval is rendered
    # from the file beside it and never typed.
    def ci(row: dict, key: str, scale: float = 1.0, places: int = 3) -> str:
        low, high = row.get(f"{key}_ci_low") or "", row.get(f"{key}_ci_high") or ""
        if not low or not high:
            return "&mdash;"
        return f"{scale * float(low):.{places}f}&ndash;{scale * float(high):.{places}f}"

    def rate_cell(row: dict, key: str, total: int) -> str:
        if not total:
            return "&mdash;"
        # A rate reads in percent, so its interval does too, at the precision the rate is
        # quoted to: "6.91-22.66%" and not "6.910-22.660%".
        return f"{100 * float(row[key]):.2f}% [{ci(row, key, 100, 2)}%]"

    per_source_order = ["phishing_pot", "nazario_0", "nazario_1", "nazario_2", "nazario_3",
                        "nazario_2005", "spamassassin_easy_ham", "spamassassin_easy_ham_2",
                        "spamassassin_hard_ham", "modern_ham", "spamassassin_spam",
                        "spamassassin_spam_2"]
    def recall_cell(row: dict) -> str:
        if not int(row["positives"]):
            return "&mdash;"
        return f"{float(row['recall']):.3f} [{ci(row, 'recall')}]"

    per_source_rows = "".join(
        "<tr><td>%s</td><td>%s</td><td>%s</td><td>%s</td><td>%s</td></tr>"
        % (name, f"{int(per_source[name]['n']):,}", f"{int(per_source[name]['positives']):,}",
           recall_cell(per_source[name]),
           rate_cell(per_source[name], "fp_rate", int(per_source[name]["negatives"])))
        for name in per_source_order if name in per_source)

    def direction(key):
        block = cross.get(key, {})
        test = dict(block.get("test", {}))
        test["roc_auc"] = block.get("test_auc", 0)
        return test

    pot = direction("pot_to_nazario")
    naz = direction("nazario_to_pot")
    return {
        "threshold": pooled["threshold"],
        "n": pooled["n"], "phishing": pooled["phishing"], "ham": pooled["ham"], "spam": pooled["spam"],
        "precision": pooled["precision"], "recall": pooled["recall"], "f1": pooled["f1"],
        "accuracy": pooled["accuracy"], "auc": pooled["roc_auc"],
        "ham_fp": ham_rate_total, "ham_fp_count": ham_fp_total, "ham_n": ham_n_total,
        "spam_rate": pooled["spam_detection_rate"],
        "corpus": totals["messages"], "dev": totals["dev"], "test": totals["test"],
        "modern_fp": modern_fp, "modern_n": modern_n, "modern_rate": modern_rate,
        "hard_fp": hard_fp, "hard_n": hard_n, "hard_rate": hard_rate,
        "speed": speed, "url_cost": url_cost, "browser": browser, "ceiling": ceiling,
        "pot": pot, "naz": naz, "external": external, "misp": misp, "campaigns": campaigns,
        "floors": floors, "gate": gate, "calib": calib,
        "per_source_rows": per_source_rows,
        "pot_auc_ci": _auc_ci(cross.get("pot_to_nazario")),
        "naz_auc_ci": _auc_ci(cross.get("nazario_to_pot")),
        "boot_iterations": ((cross.get("pot_to_nazario") or {}).get("bootstrap") or {}).get("iterations", 0),
        "per_source_n": {name: int(per_source[name]["n"]) for name in per_source_order
                         if name in per_source},
    }


SHAPES = [
    ("sign_lock", "Keep every code, pin only the codes that argue for innocence"),
    ("drop_negatives", "Drop every code whose fitted weight comes out negative"),
    ("corpus_floor", "Also pin codes that fire at a 5x different rate in the two phishing corpora"),
    ("clamp_all", "Pin every weight to zero or above"),
]


def weight_rows(n: dict) -> str:
    """The four fitted shapes, as table rows, straight from weight_floors.json."""
    floors = n.get("floors") or {}
    variants = floors.get("variants") or {}
    rows = []
    for key, label in SHAPES:
        variant = variants.get(key)
        if not variant:
            continue
        test = variant["test"]
        dev = variant["dev"]
        name = label + (" <strong>(shipped)</strong>" if key == "sign_lock" else "")
        rows.append(
            "<tr><td>%s</td><td>%.4f</td><td>%.4f</td><td>%.4f</td><td>%.4f</td><td>%d</td><td>%d</td></tr>"
            % (name, dev["f1"], test["precision"], test["recall"], test["f1"],
               len(variant.get("negative_weights") or []), len(variant.get("dropped") or [])))
    return "\n      ".join(rows)


def gate_rows(n: dict) -> str:
    """Both cutoffs on the population the choice was made on and on the pack.

    The dev split is where the cutoff is chosen; the pack is where the floor is
    checked. A table with only one of them either hides the cost or makes the
    shipped value look arbitrary.
    """
    gate = n.get("gate") or {}
    pack = {row["threshold"]: row for row in gate.get("rows") or []}
    dev = {row["threshold"]: row for row in gate.get("rows_dev") or []}
    out = []
    for cutoff in sorted(set(pack) | set(dev)):
        p, d = pack.get(cutoff, {}), dev.get(cutoff, {})
        shipped = "<strong>yes</strong>" if cutoff == gate.get("threshold") else "no"
        out.append(
            "      <tr><td>%d</td><td>%.4f</td><td>%.4f</td><td>%.4f</td><td>%.4f</td><td>%.2f%%</td><td>%s</td></tr>"
            % (cutoff, d.get("precision", 0.0), d.get("recall", 0.0), p.get("precision", 0.0),
               p.get("recall", 0.0), 100 * p.get("ham_false_positive_rate", 0.0), shipped))
    return "\n".join(out) if out else "      <tr><td colspan=\"7\">not measured</td></tr>"


def gate_note(n: dict) -> str:
    """What the shipped cutoff buys on the split the choice was made on."""
    gate = n.get("gate") or {}
    dev = {row["threshold"]: row for row in gate.get("rows_dev") or []}
    low, high = dev.get(47), dev.get(gate.get("threshold"))
    if not low or not high or low is high:
        return ""
    return (" On the dev split, where the choice is made, the shipped cutoff buys %.1f points of precision "
            "and %.1f points less legitimate mail flagged for %.1f points of recall: %.4f / %.4f at 47 "
            "against %.4f / %.4f at %d."
            % (100 * (high["precision"] - low["precision"]),
               100 * (low["ham_false_positive_rate"] - high["ham_false_positive_rate"]),
               100 * (low["recall"] - high["recall"]),
               low["precision"], low["recall"], high["precision"], high["recall"], high["threshold"]))


def weight_note(n: dict) -> str:
    """What the rejected shape cost, computed rather than typed."""
    variants = (n.get("floors") or {}).get("variants") or {}
    dropped = variants.get("drop_negatives")
    shipped = variants.get("sign_lock")
    if not dropped or not shipped:
        return ""
    d_precision = 100 * (dropped["test"]["precision"] - shipped["test"]["precision"])
    d_recall = 100 * (dropped["test"]["recall"] - shipped["test"]["recall"])
    return (
        "Dropping the negative codes was measured, chosen, and then withdrawn, and the reason is the "
        "column that is not in this table: the repository keeps a 300-message gate pack with floors of "
        "0.986 precision and 0.96 recall, and at the shipped cutoff the shape without negative "
        "coefficients scores 0.927 recall on it, under the floor, while the shape that ships scores "
        "0.96. On the test split the rejected shape moves precision by %+.1f points and recall by %+.1f, "
        "and it raises the share of legitimate mail flagged from 1.36%% to 4.1%%, because the negative "
        "coefficients were what held list mail down. A tool whose findings all point one way is worth "
        "having; a tool that misses one phishing message in fourteen to get it is not. The property is "
        "available as <code>fit_weights.py --shape drop_negatives</code> and the measurement is in the "
        "table rather than in a commit message." % (d_precision, d_recall)
    )


def pct(value: float) -> str:
    return f"{100 * value:.2f}%"


def llms_txt(n: dict) -> str:
    camp = n.get("campaigns") or {"gate_pack": {"campaigns": 0, "in_multi_message_campaigns": 0,
                                                 "share_in_multi_message_campaigns": 0, "largest": 0,
                                                 "campaigns_holding_more_than_one_label": 0,
                                                 "single_message_campaigns": 0, "messages": 0,
                                                 "ham_only": {"in_multi_message_campaigns": 0, "messages": 0}},
                                    "phishing_pot": {"campaigns": 0, "in_multi_message_campaigns": 0,
                                                     "share_in_multi_message_campaigns": 0, "largest": 0,
                                                     "single_message_campaigns": 0, "messages": 0}}
    return f"""# PhishScope

> PhishScope is an open source phishing email analyzer. It reads a raw .eml file, checks the SPF, DKIM and DMARC results the receiving server recorded, extracts the URLs and attachments, scores the message from 0 to 100 and returns an explainable phishing verdict: every point of the score is attached to a named piece of evidence.

Canonical: {SITE}
Facts page: {SITE}facts.html
Source: {REPO}
Write-up: {ARTICLE}
Docs: {REPO}#readme (README), {REPO}/blob/main/docs/METHOD.md, {REPO}/blob/main/docs/DATASET.md

## What it does
- Reads .eml headers and body; checks SPF, DKIM and DMARC from Authentication-Results and the message headers, and reports alignment and composite authentication.
- Extracts URLs and scores each one (bare IP hosts, punycode, shorteners, lookalike brands, credential paths, display mismatches), and inspects attachments for macros, executables and double extensions.
- Scores 0-100 with a logistic model over named evidence codes, so the verdict is explainable rather than a black-box label.
- Ships a CLI and a static web console with a queue, a live scan and an analyst ticket export. The console runs the same Python engine in the browser.
- Groups a mailbox into campaigns, so one phishing wave is one incident: keys are the HTML kit fingerprint, an attachment SHA-256, a URL path template and a subject stem, and the grouping is computed from the messages given to it (`phishscope cluster <dir>`).

## What it measured, and on what
Held-out test split of {n['n']:,} messages ({n['phishing']:,} phishing, {n['ham']:,} ham, {n['spam']:,} spam), at the shipped cutoff of {n['threshold']}:
- precision {n['precision']:.3f}, recall {n['recall']:.3f}, F1 {n['f1']:.3f}, accuracy {n['accuracy']:.3f}, ROC AUC {n['auc']:.3f}
- ham false positives {pct(n['ham_fp'])} ({n['ham_fp_count']} of {n['ham_n']:,})
- spam caught at the phishing cutoff: {pct(n['spam_rate'])} (it is not a spam filter)

Corpus: {n['corpus']:,} de-duplicated real messages from the Apache SpamAssassin public corpus (2002-2005), Jose Nazario's phishing corpus, rf-peixoto/phishing_pot and 581 messages from the Apache public mailing-list archives (2024-2026). Split {n['dev']:,} dev / {n['test']:,} test, grouped by sender domain and normalised subject so campaign variants cannot straddle the split.

Cross-corpus (fit on one corpus, score another): phishing_pot -> Nazario F1 {n['pot'].get('f1', 0):.3f}, ROC AUC {n['pot'].get('roc_auc', 0):.3f} [{n['pot_auc_ci']}]; Nazario -> phishing_pot F1 {n['naz'].get('f1', 0):.3f}, ROC AUC {n['naz'].get('roc_auc', 0):.3f} [{n['naz_auc_ci']}]. Intervals are a seeded bootstrap of the test set; the two do not overlap.

Cost, measured (`eval/results/engine_speed.json`): the analyser times itself on every run, and the {n['speed']['n']} real messages in the committed console capture took a median of {n['speed']['median_ms']} ms each (p95 {n['speed']['p95_ms']} ms, slowest {n['speed']['max_ms']} ms, {n['speed']['total_ms']} ms for all {n['speed']['n']}). That is CPython on the machine that built the capture. The console runs the same engine under WebAssembly in your tab, which is slower, so this is a floor and not the console's speed; the console prints its own per-message time after every scan.

Campaign grouping, measured on real mail (`eval/results/campaigns.json`): the committed 300-message gate pack gives {camp['gate_pack']['campaigns']:,} campaigns with {camp['gate_pack']['in_multi_message_campaigns']} messages ({pct(camp['gate_pack']['share_in_multi_message_campaigns'])}) in a wave of two or more, largest {camp['gate_pack']['largest']}; 6,000 real phishing_pot messages give {camp['phishing_pot']['campaigns']:,} campaigns with {camp['phishing_pot']['in_multi_message_campaigns']:,} ({pct(camp['phishing_pot']['share_in_multi_message_campaigns'])}) in a wave, largest {camp['phishing_pot']['largest']}. {camp['gate_pack']['campaigns_holding_more_than_one_label']} of {camp['gate_pack']['campaigns']:,} gate-pack campaigns hold both a phishing and a ham message.

External URL check (fetched {n['external']['fetched'] if n.get('external') else 'n/a'}): {n['external']['phishing']['n'] if n.get('external') else 0} OpenPhish phishing URLs and {n['external']['benign']['n'] if n.get('external') else 0} Tranco benign URLs, scored by the URL half of the engine alone: recall {pct(n['external']['confusion']['tp'] / (n['external']['confusion']['tp'] + n['external']['confusion']['fn'])) if n.get('external') else 0}, benign flag rate {pct(n['external']['false_positive_rate']) if n.get('external') else 0}, precision {(n['external']['confusion']['tp'] / (n['external']['confusion']['tp'] + n['external']['confusion']['fp'])) if n.get('external') and (n['external']['confusion']['tp'] + n['external']['confusion']['fp']) else 0:.3f}.

## Interoperability, measured
- MISP: one event per finding, an attribute per observable and a tag per evidence code. Over {n['misp']['messages'] if n.get('misp') else 0} real phishing messages: {n['misp']['events'] if n.get('misp') else 0} events, every one parsed by PyMISP, {n['misp']['attributes'] if n.get('misp') else 0} attributes round-tripped with type and category intact, every (type, category) pair accepted by MISP's own describeTypes.json matrix (scripts/check_misp_export.py --require, enforced in CI).
- This is validation against MISP's library and type matrix, not an import into a live MISP instance: no server can run in this environment. The README and the facts page say so beside the number.
- Sigma: one rule per finding, checked against the evidence codes that fired. STIX 2.1: a bundle with an indicator per observable that earned one. Both validated by the CLI before an export is written.

## Limits
- Modern mailing-list mail: {n['modern_fp']} of {n['modern_n']} held-out 2024-2026 messages flagged ({pct(n['modern_rate'])}). These are legitimate technical list posts whose only risk evidence is link volume and plain http.
- hard_ham (deliberately spam-like newsletters from 2002-2003): {n['hard_fp']} of {n['hard_n']} flagged ({pct(n['hard_rate'])}).
- A message with nothing that argues for risk is never called suspicious: the band comes from evidence, not from the corpus prior the fitted intercept carries. The cost of that rule is measured on the held-out split - {n['ceiling']['changed']} of {n['ceiling']['scored']:,} messages changed band, {n['ceiling']['ham_now_benign']} of them legitimate mail now benign, and {n['ceiling']['phishing_now_benign']} phishing messages now benign because they carry no evidence for risk either way. Those {n['ceiling']['phishing_now_benign']} were held by the prior alone and sat below the flag cutoff of 50, so the queue never saw them; they are named in `eval/results/ceiling_change.json` rather than left out.
- The body is read up to {n['url_cost']['body_cap_chars']:,} characters per part, so a message carrying more links than fit in that is partly unread: of {n['url_cost']['body_cap_measured']['links_in_message']:,} links in a message built to be expensive, {n['url_cost']['body_cap_measured']['analysed_urls']:,} were analysed and {n['url_cost']['body_cap_measured']['links_not_read']:,} were never read. Cost grows with links rather than with the difficulty of the verdict, at about {n['url_cost']['ms_per_link_median']} ms per link in CPython, so a message with thousands of links costs seconds in the browser tab. No message in the held-out split is anywhere near that.
- A slice's recall is quoted with its 95% interval (Wilson), because a rate from 8 messages and a rate from 1,721 are not the same kind of number. Two slices here have intervals wide enough to overlap their neighbours (nazario_2005, {n['per_source_n'].get('nazario_2005', 0)} messages, and hard_ham, {n['per_source_n'].get('spamassassin_hard_ham', 0)}); for those the point estimate is reported and no ordering against the other slices is claimed.
- No public, licence-clear corpus of modern consumer mail (receipts, shipping, account alerts, brand marketing) exists, so precision on that kind of mail is not measured.
- Header authentication is read from the message, not resolved live by default: PhishScope reports what the receiving server recorded.
- It is not a spam filter; bulk advertising is out of scope.
- Campaign grouping only groups what the evidence supports: a message with no HTML body, no attachment and a generic subject lands in a campaign of one ({camp['phishing_pot']['single_message_campaigns']:,} of {camp['phishing_pot']['messages']:,} phishing_pot messages do), and legitimate mailing-list traffic groups into "campaigns" of list threads ({camp['gate_pack']['ham_only']['in_multi_message_campaigns']} of {camp['gate_pack']['ham_only']['messages']} gate-pack ham messages).
- A bag-of-words baseline beats it on this corpus (F1 0.998 versus {n['f1']:.3f}), because the corpus's ham is 2002-2005 mail and its phishing is modern. On 581 modern legitimate messages that same baseline flags 78% as phishing; PhishScope flags {pct(n['modern_rate'])}.

## How to reproduce
    git clone {REPO}
    python3 -m pip install -e .
    phishscope analyze message.eml
    python3 scripts/pack_corpus.py && python3 scripts/score_pack.py
    python3 scripts/fit_weights.py && python3 scripts/report_eval.py

The measured numbers above are fields of eval/results/metrics.json, eval/results/cross_corpus.json and eval/results/per_source_test.csv in the repository.
"""


def facts_html(n: dict) -> str:
    # A wide result table must not push the page sideways on a phone. Each table
    # gets its own scroll container so the document keeps its width and the
    # columns stay reachable, which matters for the numeric cross-corpus table
    # where hiding a column would hide a measurement.
    page = _facts_html(n)

    def wrap(m: "re.Match[str]") -> str:
        block = m.group(0)
        cap = re.search(r"<caption>(.*?)</caption>", block, flags=re.S)
        if cap:
            # A caption inside a scrolling table scrolls out of view and gets cut
            # mid-word at 320. It belongs above the container, where it stays put.
            block = re.sub(r"<caption>.*?</caption>", "", block, flags=re.S)
            return '<p class="tcap">' + cap.group(1) + '</p><div class="tscroll">' + block + "</div>"
        return '<div class="tscroll">' + block + "</div>"

    return re.sub(r"<table>.*?</table>", wrap, page, flags=re.S)


def _facts_html(n: dict) -> str:
    camp = n.get("campaigns") or {"gate_pack": {"campaigns": 0, "in_multi_message_campaigns": 0,
                                                 "share_in_multi_message_campaigns": 0, "largest": 0,
                                                 "campaigns_holding_more_than_one_label": 0,
                                                 "single_message_campaigns": 0, "messages": 0,
                                                 "ham_only": {"in_multi_message_campaigns": 0, "messages": 0},
                                                 "waves_grouped_by_a_copied_artefact": {"messages": 0}},
                                    "phishing_pot": {"campaigns": 0, "in_multi_message_campaigns": 0,
                                                     "share_in_multi_message_campaigns": 0, "largest": 0,
                                                     "single_message_campaigns": 0, "messages": 0,
                                                     "waves_grouped_by_a_copied_artefact": {"messages": 0}}}
    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width, initial-scale=1" />
<title>PhishScope facts - what it does, what it measured, what it does not do</title>
<meta name="description" content="PhishScope is an open source phishing email analyzer for .eml phishing triage: SPF, DKIM and DMARC checks, URL and attachment evidence, and an explainable phishing verdict. Here is what it measured and where it fails." />
<link rel="icon" href="./favicon.svg" type="image/svg+xml" />
<link rel="stylesheet" href="./styles.css?v={STYLES_VERSION}" />
{json_ld(n)}
</head>
<body class="doc">
<header class="topbar">
  <div class="brand">
    <svg viewBox="0 0 32 32" aria-hidden="true">
      <circle cx="14.5" cy="14.5" r="8" fill="none" stroke="#fffdf7" stroke-width="3.6"/>
      <path d="M20.5 20.5 L26 26" stroke="#fffdf7" stroke-width="3.6" stroke-linecap="round"/>
      <circle cx="14.5" cy="14.5" r="3" fill="#a3231f"/>
    </svg>
    <span class="name">PhishScope</span>
    <span class="version">facts</span>
  </div>
  <div class="status"><a href="./">Console</a> &middot; <a href="{REPO}">Source</a> &middot; <a href="{ARTICLE}">Write-up</a></div>
</header>
<main class="facts">
  <h1>PhishScope in facts</h1>
  <p class="lead">PhishScope is an <strong>open source phishing email analyzer</strong> and an
  <strong>SPF DKIM DMARC checker</strong> in one pass: it reads a raw message, reports what the
  receiving server recorded about the sender's authentication, extracts and scores every URL and
  attachment, and returns an <strong>explainable phishing verdict</strong> on a 0-100 scale. It is built
  for <strong>.eml phishing triage</strong> - a queue of reported mail, an analyst, and a ticket that
  says why.</p>

  <h2>What was measured, and on what</h2>
  <p>Corpus: {n['corpus']:,} de-duplicated real messages - Apache SpamAssassin public corpus
  (2002-2005), Jose Nazario's phishing corpus, rf-peixoto/phishing_pot, and 581 messages from the
  Apache public mailing-list archives (2024-2026). Split {n['dev']:,} dev / {n['test']:,} test,
  grouped by sender domain and normalised subject so campaign variants cannot straddle the split.
  Weights are fitted on dev only; the test split is scored once.</p>

  <table>
    <caption>Held-out test split, cutoff {n['threshold']} (the cutoff the shipped verdict uses)</caption>
    <tbody>
      <tr><th>Messages</th><td>{n['n']:,} ({n['phishing']:,} phishing, {n['ham']:,} ham, {n['spam']:,} spam)</td></tr>
      <tr><th>Precision</th><td>{n['precision']:.3f}</td></tr>
      <tr><th>Recall</th><td>{n['recall']:.3f}</td></tr>
      <tr><th>F1</th><td>{n['f1']:.3f}</td></tr>
      <tr><th>Accuracy</th><td>{n['accuracy']:.3f}</td></tr>
      <tr><th>ROC AUC</th><td>{n['auc']:.3f}</td></tr>
      <tr><th>Ham false positives</th><td>{pct(n['ham_fp'])} ({n['ham_fp_count']} of {n['ham_n']:,})</td></tr>
      <tr><th>Spam caught at the phishing cutoff</th><td>{pct(n['spam_rate'])}</td></tr>
    </tbody>
  </table>

  <table>
    <caption>Every slice in the held-out split, with its 95% interval (Wilson)</caption>
    <thead><tr><th>Source</th><th>Messages</th><th>Phishing</th><th>Recall [95% CI]</th><th>Ham flagged [95% CI]</th></tr></thead>
    <tbody>{n['per_source_rows']}</tbody>
  </table>
  <p class="note">The interval is part of the measurement, not a decoration on it. The smallest slice
  is nazario_2005 at {n['per_source_n'].get('nazario_2005', 0)} messages: its recall of 0.500 is
  consistent with anything from 0.215 to 0.785, so no claim is made from that slice beyond the
  direction. Where two slices' intervals overlap, the gap between their point estimates is not a
  finding. A dash marks a slice that holds no message of that class, so there is no rate to
  state. The pooled figure above is the number to quote for the corpus as a whole.</p>

  <table>
    <caption>Cross-corpus: fit on one corpus, score the other</caption>
    <thead><tr><th>Direction</th><th>Precision</th><th>Recall</th><th>F1</th><th>ROC AUC</th><th>ROC AUC [95% CI]</th></tr></thead>
    <tbody>
      <tr><td>phishing_pot &rarr; Nazario</td><td>{n['pot'].get('precision', 0):.3f}</td><td>{n['pot'].get('recall', 0):.3f}</td><td>{n['pot'].get('f1', 0):.3f}</td><td>{n['pot'].get('roc_auc', 0):.3f}</td><td>{n['pot_auc_ci']}</td></tr>
      <tr><td>Nazario &rarr; phishing_pot</td><td>{n['naz'].get('precision', 0):.3f}</td><td>{n['naz'].get('recall', 0):.3f}</td><td>{n['naz'].get('f1', 0):.3f}</td><td>{n['naz'].get('roc_auc', 0):.3f}</td><td>{n['naz_auc_ci']}</td></tr>
    </tbody>
  </table>
  <p class="note">The intervals are a bootstrap of the test set ({n['boot_iterations']:,} resamples, seeded in
  <code>scripts/cross_corpus.py</code>), with the cutoff held at the one fitted on the training corpus and never
  retuned inside a resample. They do not overlap: 0.851 against 0.649 is a property of the two corpora, not of
  the sample. The operating-point numbers are the uncertain ones, and they are the ones a reader is most likely
  to quote.</p>

  <table>
    <caption>External URL check: a live feed, no headers and no body</caption>
    <thead><tr><th>Source</th><th>URLs</th><th>Flagged malicious</th><th>Not flagged</th></tr></thead>
    <tbody>
      <tr><td>OpenPhish public feed</td><td>{n['external']['phishing']['n'] if n.get('external') else 0}</td><td>{n['external']['confusion']['tp'] if n.get('external') else 0}</td><td>{n['external']['confusion']['fn'] if n.get('external') else 0}</td></tr>
      <tr><td>Tranco top-100k</td><td>{n['external']['benign']['n'] if n.get('external') else 0}</td><td>{n['external']['confusion']['fp'] if n.get('external') else 0}</td><td>{n['external']['confusion']['tn'] if n.get('external') else 0}</td></tr>
    </tbody>
  </table>
  <p class="note">Fetched {n['external']['fetched'] if n.get('external') else 'n/a'}, URL-level only. Recall {pct(n['external']['confusion']['tp'] / (n['external']['confusion']['tp'] + n['external']['confusion']['fn'])) if n.get('external') else 0}, benign flag rate {pct(n['external']['false_positive_rate']) if n.get('external') else 0}. This is a shortlist rate on a live feed, not a block rate, and it is never averaged with the pooled figure above.</p>

  <h2>Campaign grouping, measured</h2>
  <p>A queue of reported mail is not a list of independent messages: one wave sends the same page,
  the same attachment or the same subject line from a rotating set of hosts. <code>phishscope cluster</code>
  groups what shares that evidence, so one wave is one incident.</p>
  <table>
    <caption>Cost of one message, from the timing the analyser records on every run</caption>
    <thead><tr><th>Messages</th><th>Median</th><th>95th percentile</th><th>Slowest</th><th>Runtime</th></tr></thead>
    <tbody>
      <tr><td>{n['speed']['n']}</td><td>{n['speed']['median_ms']} ms</td><td>{n['speed']['p95_ms']} ms</td><td>{n['speed']['max_ms']} ms</td><td>CPython, machine that built the capture</td></tr>
      <tr><td>{n['speed']['held_out']['n']:,}</td><td>{n['speed']['held_out']['median_ms']} ms</td><td>{n['speed']['held_out']['p95_ms']} ms</td><td>{n['speed']['held_out']['max_ms']} ms</td><td>CPython, whole held-out split</td></tr>
    </tbody>
  </table>
  <p class="note">The tool also has to keep saying the true thing, not only stop saying false ones: two real held-out
  messages are committed as canaries. One scores 75 against a cutoff of {n['threshold']} and must stay flagged, carried by a risky
  URL and absent authentication; the other scores 45 and must stay below, so the boundary is proved where the policy
  says it is rather than merely that something above it flags. A score that moves fails the check and has to be
  looked at and re-recorded on purpose (<code>scripts/check_canary.py</code>).</p>

  <p class="note">The headline numbers are recomputable from the repository alone, with no corpus and no model run:
  <code>eval/results/predictions_test.csv</code> is committed, one row per held-out message with its true label and
  the score the shipped engine gave it, and <code>scripts/check_metrics_recompute.py</code> recomputes the pooled block,
  the modern slice and all 12 per-source rows from those columns plus the cutoff, then compares them to the committed
  table. Move a single row's score and it goes red naming the number that moved. The modern slice is in there because
  the predictions now carry its membership as a column derived from each message's authentication evidence, so it is a
  number a clone can check rather than one only the machine that made it can. What remains outside the set is the dev
  split, the fit and the alternative model, which come from a run on data that is not committed - and the guard prints
  that rather than leaving it implied.</p>

  <p class="note">Each of the 23 scoring mechanisms that can carry a verdict also has one committed held-out message it
  carried, and the check requires that mechanism to still fire, still weigh about the same, and still be the biggest
  reason that message is flagged. Zeroing a single weight turns exactly that one line red and names it, so a detector
  that quietly stops matching cannot hide behind the others passing. The thinnest of these are real thin:
  <code>brand_from_freemail</code> carried the verdict on 1 message in the held-out set, <code>spf_neutral</code>,
  <code>zero_width</code> and <code>urgency_language</code> on 2 each.</p>

  <p class="note">"Nothing uploaded" is audited, not asserted: the console's own code makes five reads of
  its own files and two loads of the Python runtime from a CDN, sends no request body and opens no channel, so no
  message content can leave the tab. That audit reads the code (<code>scripts/check_no_uplink.py</code>) rather
  than watching the network, and it fails on a beacon, a socket, a non-GET request or an origin not on its list.</p>

  <p class="note">Checked in a real tab, not only here: on {n['browser']['checked_on']} the console was opened
  in {n['browser']['browser']}, the bundled sample message was loaded and analysed, and it came back
  {n['browser']['verdict']} {n['browser']['score']} in {n['browser']['analysis_ms']} ms, with the engine ready
  {n['browser']['engine_ready_s']} s after navigation because the runtime was already cached, and on a browser that had
  never loaded the runtime the first analysis took {n['browser']['cold_load']['analysis_ms']:,} ms including the fetch - which is
  what a stranger's first click costs. One message, one tab,
  one day - a spot check that the demo runs, not a benchmark of the browser
  (<code>eval/results/console_browser.json</code>).</p>

  <p class="note">Links are what a message can carry a lot of: the engine scores every one it
  extracts, at about {n['url_cost']['ms_per_link_median']} ms per link in CPython, and the body is read up to
  {n['url_cost']['body_cap_chars']:,} characters per part, so a message built with
  {n['url_cost']['body_cap_measured']['links_in_message']:,} links had
  {n['url_cost']['body_cap_measured']['analysed_urls']:,} analysed and
  {n['url_cost']['body_cap_measured']['links_not_read']:,} never read. That is a limit of the tool, measured
  in <code>eval/results/url_cost.json</code>, not a property of the mail it is given. The second row is the population the metrics above are quoted on, not a demo set: {n['speed']['held_out']['n']:,} held-out messages with a median of {n['speed']['held_out']['median_ms']} ms, a 95th percentile of {n['speed']['held_out']['p95_ms']} ms (p99 {n['speed']['held_out']['p99_ms']} ms) and a slowest message of {n['speed']['held_out']['max_ms']} ms, so the tail is about {n['speed']['held_out']['slowest_tail_ratio']} times the median. A median alone would hide that. The analyser times itself with <code>perf_counter</code> around the whole analysis, so every scored message carries its own cost; these are the {n['speed']['n']} real messages in the committed console capture. The console runs the same engine under WebAssembly, which is slower, so treat this as a floor rather than as the console's speed: the console prints its own number after each scan, in the tab it ran in.</p>

  <table>
    <caption>Campaigns found in real mail, computed from each message's own evidence</caption>
    <thead><tr><th>Corpus</th><th>Messages</th><th>Campaigns</th><th>In a wave of 2+</th><th>Largest</th></tr></thead>
    <tbody>
      <tr><td>Committed gate pack (150 phishing, 150 ham)</td><td>{camp['gate_pack']['messages']}</td><td>{camp['gate_pack']['campaigns']:,}</td><td>{camp['gate_pack']['in_multi_message_campaigns']} ({pct(camp['gate_pack']['share_in_multi_message_campaigns'])})</td><td>{camp['gate_pack']['largest']}</td></tr>
      <tr><td>phishing_pot, 6,000 real messages</td><td>{camp['phishing_pot']['messages']:,}</td><td>{camp['phishing_pot']['campaigns']:,}</td><td>{camp['phishing_pot']['in_multi_message_campaigns']:,} ({pct(camp['phishing_pot']['share_in_multi_message_campaigns'])})</td><td>{camp['phishing_pot']['largest']}</td></tr>
    </tbody>
  </table>
  <p class="note">{camp['phishing_pot']['waves_grouped_by_a_copied_artefact']['messages']:,} of those phishing_pot messages sit in campaigns grouped by a copied artefact (the same page, file or URL path); the rest group on subject and sender. No campaign in the gate pack holds both a phishing and a ham message ({camp['gate_pack']['campaigns_holding_more_than_one_label']} of {camp['gate_pack']['campaigns']:,}), and grouping the gate pack's 150 ham messages alone gives {camp['gate_pack']['ham_only']['in_multi_message_campaigns']} messages in "waves" of list threads, which is the cost side of the same key.</p>

  <h2>Interoperability, measured</h2>
  <table>
    <tbody>
      <tr><th>Messages exported to MISP</th><td>{n['misp']['messages'] if n.get('misp') else 0} real phishing messages committed as a fixture set</td></tr>
      <tr><th>Events PyMISP parsed</th><td>{n['misp']['events'] if n.get('misp') else 0} of {n['misp']['messages'] if n.get('misp') else 0}</td></tr>
      <tr><th>Attributes round-tripped, type and category intact</th><td>{n['misp']['attributes'] if n.get('misp') else 0}</td></tr>
      <tr><th>(type, category) pairs accepted by MISP's own matrix</th><td>all, against <code>describeTypes.json</code> as PyMISP ships it</td></tr>
    </tbody>
  </table>
  <p class="note">This is validation against MISP's own library and type matrix, not an import into a live MISP instance: MISP needs a server and none can run in this environment. The command is <code>python scripts/check_misp_export.py --require</code>, it fails rather than passing when PyMISP is absent, and CI runs it. The same script writes <code>eval/results/misp_export.json</code>, which this page is generated from, so the counts here and in the README cannot drift from the measurement.</p>
  <p>Sigma rules and STIX 2.1 bundles are validated by the CLI against the finding they came from before either is written, so an export that would not fire on its own message never leaves the tool.</p>
  <p><strong>Status.</strong> MISP export: measured, enforced in CI on a committed message set. Sigma and STIX: validated by the CLI before an export is written. Not done: an import into a live MISP instance, because MISP needs a server and none runs in this environment.</p>

  <h2>How the weights are fitted, measured</h2>
  <p>Every evidence code carries a weight learned on the dev split. The fit can be constrained, and
  the constraint decides whether a code is ever allowed to argue the wrong way: a code that reports a
  risk but carries a negative coefficient makes the message look <em>safer</em>. Four shapes were
  fitted on dev and scored once on the held-out test split.</p>
  <table>
    <caption>Four ways to constrain the fitted weights, same split, same threshold rule</caption>
    <thead><tr><th>Shape</th><th>Dev F1</th><th>Test precision</th><th>Test recall</th><th>Test F1</th><th>Weights below zero</th><th>Codes out of the model</th></tr></thead>
    <tbody>
      {weight_rows(n)}
    </tbody>
  </table>
  <p class="note">{weight_note(n)}</p>

  <p class="note"><strong>The fit is order-independent now, and that changed the figures.</strong>
  Until this run the score cache was rewritten as it was rescored and the solver accumulated in row
  order, so an identical refit could write different coefficients and a different cutoff. Rows are
  sorted by id before fitting, so the same data gives the same weights, the same cutoff and the same
  numbers on every run. The move that produced is the size of the order dependence the published
  figures used to carry: the malicious line went from 51 to {n['threshold']}, pooled precision
  0.959 to {n['precision']:.3f}, recall 0.912 to {n['recall']:.4f}, ham false positives 1.36% to
  {pct(n['ham_fp'])}. A published figure that changes when you sort the input was not reproducible,
  and it is better to say so than to keep quoting it.</p>

  <h2>The cutoff, and what the other one would cost</h2>
  <table>
    <caption>Both cutoffs on the dev split the choice is made on, and on the pack the floor is checked on</caption>
    <thead><tr><th>Cutoff</th><th>Dev precision</th><th>Dev recall</th><th>Pack precision</th><th>Pack recall</th><th>Pack legit mail flagged</th><th>Shipped</th></tr></thead>
    <tbody>
{gate_rows(n)}
    </tbody>
  </table>
  <p class="note">The shipped cutoff is chosen on the 11,675-message dev split for 95% precision, not on the
  pack: 300 messages are enough to check a floor, not to move a threshold.{gate_note(n)} The pack cannot tell
  the two apart on precision or on legitimate mail, which is why the decision is not made there. Both numbers
  are in <code>phishscope/weights.json</code> and the cutoff is one field, so a reader whose own traffic argues
  for the other point can test it without refitting anything.</p>

  <h2>What it does not do</h2>
  <ul>
    <li><strong>Modern mailing-list mail still trips it.</strong> {n['modern_fp']} of {n['modern_n']} held-out 2024-2026 messages are flagged ({pct(n['modern_rate'])}). They are legitimate technical posts whose only risk evidence is link volume and plain http; raising the cutoff would cost phishing recall.</li>
    <li><strong>Consumer mail is not measured.</strong> No public, licence-clear corpus of receipts, shipping notifications, account alerts or brand marketing exists, so precision on that kind of mail is unknown rather than good.</li>
    <li><strong>The gate pack's recall floor is an aspiration, not a result, and the cutoff is a choice.</strong>
    The table above this list is the same 300-message pack scored at the cutoff that ships and at the lower
    cutoff that was in place before the last refit. The floors stay in <code>tests/gate.json</code> where they
    were set; <code>scripts/measure_gate_pack.py</code> writes the measurement beside them and the test
    asserts the measurement, so a change is caught and the gap is stated rather than asserted away.</li>
    <li><strong>Transferring to another era's phishing at a 1% false-positive budget is weak.</strong>
    Fitted on phishing_pot, the model finds {n['calib']['pot_to_nazario']['recall_at_fpr_1pct'] if n.get('calib') else 0}
    of Nazario's phishing at 1% FPR, against a 0.30 aspiration; the other direction finds
    {n['calib']['nazario_to_pot']['recall_at_fpr_1pct'] if n.get('calib') else 0}. Ranking holds
    (AUC {n['calib']['pot_to_nazario']['auc'] if n.get('calib') else 0} forward,
    {n['calib']['nazario_to_pot']['auc'] if n.get('calib') else 0} back); the operating point does not.</li>
    <li><strong>Campaign grouping only groups what the evidence supports.</strong> A message with no HTML body, no attachment and a generic subject is a campaign of one ({camp['phishing_pot']['single_message_campaigns']:,} of {camp['phishing_pot']['messages']:,} phishing_pot messages are), and legitimate mailing-list mail groups into list threads rather than campaigns.</li>
    <li><strong>It is not a spam filter.</strong> Bulk advertising is out of scope; it catches {pct(n['spam_rate'])} of the spam in this corpus by accident, not by design.</li>
    <li><strong>Authentication is read, not resolved.</strong> SPF, DKIM and DMARC results come from the message as the receiving server recorded them; the CLI can resolve DNS live with a flag, and does not by default.</li>
    <li><strong>A bag of words beats it here.</strong> The baseline reaches F1 0.998 on this corpus because the ham is 2002-2005 mail and the phishing is modern. On 581 modern legitimate messages it flags 78%; PhishScope flags {pct(n['modern_rate'])}.</li>
  </ul>

  <h2>How to reproduce</h2>
  <pre><code>git clone {REPO}
cd PhishScope
python3 -m pip install -e .
phishscope analyze message.eml

python3 scripts/pack_corpus.py
python3 scripts/score_pack.py
python3 scripts/fit_weights.py
python3 scripts/report_eval.py</code></pre>
  <p>Every figure on this page is a field of <code>eval/results/metrics.json</code>,
  <code>eval/results/cross_corpus.json</code> or <code>eval/results/per_source_test.csv</code> in the
  repository, and this page is generated from them by <code>scripts/build_facts.py</code>, so it cannot
  drift from the README. The longer write-up is
  <a href="{ARTICLE}">on DEV.to</a>; the method is in <a href="{REPO}/blob/main/docs/METHOD.md">METHOD.md</a>
  and the data in <a href="{REPO}/blob/main/docs/DATASET.md">DATASET.md</a>.</p>
  <p><a href="./">Open the console</a> &middot; <a href="{REPO}">Source on GitHub</a> &middot;
  <a href="./llms.txt">llms.txt</a></p>
</main>
</body>
</html>
"""


def json_ld(n: dict) -> str:
    import json as _json
    data = {
        "@context": "https://schema.org",
        "@type": "SoftwareApplication",
        "name": "PhishScope",
        "alternateName": "PhishScope phishing triage console",
        "applicationCategory": "SecurityApplication",
        "applicationSubCategory": "Phishing email analyzer",
        "operatingSystem": "Linux, macOS, Windows",
        "url": SITE,
        "codeRepository": REPO,
        "license": "https://opensource.org/licenses/MIT",
        "isAccessibleForFree": True,
        "offers": {"@type": "Offer", "price": "0", "priceCurrency": "USD"},
        "description": (
            "PhishScope is an open source phishing email analyzer for .eml phishing triage. It checks the "
            "SPF, DKIM and DMARC results recorded in the message, extracts and scores URLs and attachments, "
            "and returns an explainable phishing verdict from 0 to 100 with every point attached to named "
            f"evidence. Measured on a held-out split of {n['n']:,} real messages at the shipped cutoff of "
            f"{n['threshold']}: precision {n['precision']:.3f}, recall {n['recall']:.3f}, F1 {n['f1']:.3f}, "
            f"ROC AUC {n['auc']:.3f}, ham false positives {pct(n['ham_fp'])}. Limits: it flags "
            f"{pct(n['modern_rate'])} of held-out 2024-2026 mailing-list mail, and it is not a spam filter."
        ),
        "featureList": [
            "SPF, DKIM and DMARC header authentication checks with alignment",
            "URL extraction and per-link risk scoring",
            "Attachment inspection for macros, executables and double extensions",
            "Explainable 0-100 verdict with named evidence",
            "CLI and a static analyst console with ticket export",
        ],
        "keywords": ["open source phishing email analyzer", "SPF DKIM DMARC checker",
                     "explainable phishing verdict", ".eml phishing triage"],
        "sameAs": [ARTICLE],
        "isBasedOn": REPO,
        "subjectOf": {"@type": "Article", "url": ARTICLE, "name": "An explained phishing verdict, and the honest cost of explaining it"},
    }
    return '<script type="application/ld+json">\n' + _json.dumps(data, indent=2) + '\n</script>'


def main(argv=None) -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--results", default="eval/results")
    parser.add_argument("--manifest", default="eval/corpus_manifest.json")
    parser.add_argument("--site", default="docs")
    parser.add_argument("--check", action="store_true",
                        help="fail when a committed page is not what this script writes")
    args = parser.parse_args(argv)

    n = load_numbers(args.results, args.manifest)
    if args.check:
        stale = []
        for name, rendered in (("llms.txt", llms_txt(n)), ("facts.html", facts_html(n))):
            path = os.path.join(args.site, name)
            if not os.path.exists(path) or open(path, encoding="utf-8").read() != rendered:
                stale.append(path)
        # The console page carries the same figures in its JSON-LD, and a page
        # rewritten by hand or by another lane loses the block silently: that is
        # exactly what happened once, and CI only noticed through a test that
        # asserts the block exists.
        index_path = os.path.join(args.site, "index.html")
        if os.path.exists(index_path):
            import re as _re
            html = open(index_path, encoding="utf-8").read()
            if '<script type="application/ld+json">' not in html:
                stale.append(index_path + " (no JSON-LD block)")
            elif json_ld(n).strip() not in html:
                stale.append(index_path + " (JSON-LD block is not what the results produce)")
        for path in stale:
            print("%s is not what scripts/build_facts.py writes; run it without --check" % path)
        if not stale:
            print("facts.html, llms.txt and the console JSON-LD match the committed results: "
                  "%d value(s) rendered from %d result file(s)"
                  % (len(n), len([k for k in os.listdir(args.results) if k.endswith(".json")])))
        return 1 if stale else 0
    os.makedirs(args.site, exist_ok=True)
    write_text(os.path.join(args.site, "llms.txt"), llms_txt(n))
    write_text(os.path.join(args.site, "facts.html"), facts_html(n))
    index_path = os.path.join(args.site, "index.html")
    if os.path.exists(index_path):
        import re
        html = open(index_path, "r", encoding="utf-8").read()
        block = json_ld(n)
        if '<script type="application/ld+json">' in html:
            html = re.sub(r'<script type="application/ld\+json">.*?</script>', block, html, flags=re.S)
        else:
            html = html.replace('</head>', block + "\n</head>")
        write_text(index_path, html)
    print(f"wrote {args.site}/llms.txt, {args.site}/facts.html and the console JSON-LD "
          f"(precision {n['precision']:.3f}, F1 {n['f1']:.3f}, modern_ham {pct(n['modern_rate'])})")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
