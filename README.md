<p align="center">
  <img src="https://raw.githubusercontent.com/Samrudh2006/PhishScope/main/docs/img/PhishScope-header.svg" alt="PhishScope: precision 0.968 on 5,112 messages, 0.81% of ham flagged (12 of 1,475), cross-corpus AUC 0.776 one way and 0.868 the other, against 0.972 in-corpus" width="940">
</p>

**[Live page: samrudh2006.github.io/PhishScope](https://samrudh2006.github.io/PhishScope/)** &nbsp;·&nbsp; runs in the browser, no install, no account, no key

**A phishing triage console: score a page or a URL, and see the evidence behind every point of the score.**


<p align="center">
  <a href="https://github.com/Samrudh2006/PhishScope/actions/workflows/ci.yml"><img alt="CI" src="https://github.com/Samrudh2006/PhishScope/actions/workflows/ci.yml/badge.svg"></a>
  <img alt="License: MIT" src="https://img.shields.io/badge/license-MIT-14243d">
  <a href="https://doi.org/10.5281/zenodo.25575362"><img alt="DOI" src="https://zenodo.org/badge/DOI/10.5281/zenodo.25575362.svg"></a>
  <img alt="Python 3.10+" src="https://img.shields.io/badge/python-3.10%2B-14243d">
  <a href="https://samrudh2006.github.io/PhishScope/"><img alt="Live console" src="https://img.shields.io/badge/live%20console-open-b42318"></a>
</p>

**PhishScope reads a raw `.eml` and returns an explained verdict**: what the mail server said about SPF, DKIM and DMARC, every link and attachment that carries risk, a 0-100 score built from named evidence, and the analyst action to take. It runs as a CLI, as JSON, and as a browser console that analyses your own message locally.

**511 tests**, CI green - `python -m pytest` runs them on every push, and `scripts/check_test_count.py` fails when this line stops matching what the suite collects.

| Precision | Ham false positives | Cross-corpus AUC |
| --- | --- | --- |
| **0.968** on the 5,112-message held-out split (`eval/results/metrics.json`, `test_pooled.precision`) | **0.81%**, 12 of 1,475 ham messages (`test_pooled.ham_false_positive_rate`) | **0.649** fit on Nazario and scored on phishing_pot, 0.851 the other way (`eval/results/cross_corpus.json`) |

The third number is the one that matters if you plan to point this at mail unlike the corpus: the ranking survives the move (AUC 0.851) but the cutoff does not, and `scripts/calibration.py` measures which of the two failure modes you are in.

Site: **https://samrudh2006.github.io/PhishScope/** - the measured splits, the honest limits, and one button to the console.

Live console: **https://samrudh2006.github.io/PhishScope/console.html** (the analyser runs in the tab via Pyodide; no message is uploaded)

**Walkthrough film (1:48):** <https://samrudh2006.github.io/PhishScope/video/phishscope-walkthrough.mp4> - a message triaged end to end, with the measured numbers on screen.


**Write-up:** [An explained phishing verdict, and the honest cost of explaining it](https://dev.to/dwivedula_samrudh_e8cad8d/phishscope-an-explained-phishing-verdict-and-the-honest-cost-of-explaining-it-23n7) - the measured results, the modern-mail false positives and the baseline that beats it on this corpus.
**Decisions:** [`DECISIONS.md`](https://github.com/Samrudh2006/PhishScope/blob/main/DECISIONS.md) - 34 numbered entries, each with the alternatives, why this one won and what it cost, including the ones that were reversed.

---

## Screenshots

| Incident queue with header inspector | Live scan, running the engine in the browser |
| --- | --- |
| ![Console](https://raw.githubusercontent.com/Samrudh2006/PhishScope/main/docs/img/console-queue.png) | ![Live scan of a real phishing message: score 100, MALICIOUS, SPF, DKIM and DMARC all none, with the evidence lines underneath](https://raw.githubusercontent.com/Samrudh2006/PhishScope/main/docs/img/console-live.png) |


| Sensors: one queue, two feeds | Authoring: a detector run against a finding in the tab |
| --- | --- |
| ![Sensors view: gateway 46 messages, 43 flagged, 1 suppressed, 31 domains first seen; reports 5 messages](https://raw.githubusercontent.com/Samrudh2006/PhishScope/main/docs/img/console-sensors.png) | ![Authoring view: a rule form, a finding picked as the test sample, and the run result showing which evidence matched and which was missing](https://raw.githubusercontent.com/Samrudh2006/PhishScope/main/docs/img/console-author.png) |

| Ticket preview before export | The same console at 390 px |
| --- | --- |
| ![Ticket](https://raw.githubusercontent.com/Samrudh2006/PhishScope/main/docs/img/console-ticket.png) | ![Mobile](https://raw.githubusercontent.com/Samrudh2006/PhishScope/main/docs/img/console-mobile.png) |

---

## What it does

- **Header authentication.** Reads `Authentication-Results` and `Received-SPF`, recomputes each DKIM body hash locally, checks whether SPF and DKIM align with the `From` domain, and flags identity mismatches between `From`, `Return-Path` and `Reply-To`. Optional live DNS (`--dns`) adds SPF record, DMARC policy and MX lookups through a stdlib resolver.
- **IOC extraction.** Every URL from HTML anchors, forms, images, plain text and headers, normalised and scored: IP literals, punycode, brand lookalikes (`paypal-secure.tld`), typosquats (`paypa1.com`), credential paths, high-abuse TLDs, shorteners, free hosting, open redirects, and link text that shows one domain while pointing at another. Attachments are sniffed by magic bytes, checked for double extensions, macros, nested archives, password-protected zips and HTML credential forms, with SHA-256 for each.
- **Evidence, not a black box.** Roughly 40 named evidence codes. Each contributes to the score with a fitted weight, and every contribution is printed next to the reason, so an analyst can disagree with a specific finding instead of the whole verdict.
- **Analyst workflow.** The console keeps an incident queue with filters, search and keyboard shortcuts; findings can be marked false positive with a reason, assigned, closed, and exported as a Markdown ticket. State persists locally.

---

## A real run

```console
$ phishscope scan tests/fixtures/signals/phish-dmarc_fail.eml
==========================================================================
PhishScope triage  100/100  [############################]  MALICIOUS
==========================================================================
source      : tests/fixtures/signals/phish-dmarc_fail.eml
from        : Dr. Benjamin Carter <cobiefule@stepcharter.org>
reply-to    : reply@2ndal7.com
return-path : cobiefule@stepcharter.org
subject     : Military Doctors Hid THIS Nerve Protocol
date        : Sat, 18 Apr 2026 20:58:15 +0000
message-id  : <69bef71a-4ca3-4b47-9357-1bbdbb497330@DB1PEPF000509E5.eurprd03.prod.outlook.com>

Authentication
  SPF   : fail  (identity stepcharter.org)
  DKIM  : fail  signatures=0 aligned=-
  DMARC : fail  (action=none)

Links (4 total, 2 flagged)
  [ 6] track.kolabokoliya.vip
        - link bounces through a redirect parameter
  [ 6] track.kolabokoliya.vip
        - link bounces through a redirect parameter

Attachments (0)
  none

Evidence
  +  9  [auth] SPF failed: sending IP is not authorised
  + 10  [auth] Outlook composite authentication failed
  + 20  [auth] DMARC failed (action=none)
  +  6  [url] riskiest link track.kolabokoliya.vip: link bounces through a redirect parameter
  +  4  [content] urgency pressure: urgent:, act now
  +  5  [content] reward/lottery framing: claim your
```
<sub>Output of the committed command on a committed fixture; nothing edited.</sub>

---

## The console: two feeds, and a detector you can write

The console is the same static page it was, with two views added.

**Sensors.** `phishscope stream --dir gateway=/spool/gateway --dir
reports=/spool/reports --jsonl findings.jsonl` tags every finding with the feed
it came from. Load that file in the console and the queue, the counts and the
suppression marks carry the sensor through: the Sensors table is built from the
rows in the file, not from a second calculation, so the page and the file cannot
disagree. The committed sample (`docs/data/stream-sample.jsonl`) is real output:
the stream command run over this repository's own fixture messages through two
feeds, after one domain was marked benign, so one row carries a real suppression
line. The screenshot above is that sample loaded.

**Authoring.** Write a detector, run it against a finding in the tab, then take
the file and commit it yourself. The console holds no write credential, has no
commit button and never talks to GitHub: it validates the rule, runs it against
the finding you picked and shows exactly which evidence matched and which was
missing, then downloads `rules/<slug>.json` and prints the two commands to commit
it. What runs afterwards is `phishscope detectors --dir rules --file message.eml`,
the same validation in `phishscope/detectors.py` that the form applies, so a rule
that passes in the browser cannot fail in the engine for a different reason.

A detector is a routing rule, not a model: it names evidence codes the analyser
already emits plus a score floor, and it decides whether that finding is one the
team wants to see. It never re-scores a message, because a hand-written rule that
silently changed a score would make every measured number in this README stop
describing the engine.


---

## A live queue, not one message at a time

`phishscope stream` runs the same engine over a queue instead of a file: one or
more mail directories, a URL list, or both, with state that survives between
messages and across restarts.

- **Per-domain and per-sender history.** A From domain nobody has seen before
  carries +6, a new sender address +2, and a domain with five or more earlier
  messages and none of them flagged carries -8. The total adjustment is capped
  at +-12, so history can nudge a verdict but never carry one: the weakest real
  authentication signal is worth more than the whole bonus. These are stated
  policy, not fitted weights, and DECISIONS PS-25 records why.
- **An analyst's mark that keeps working.** `--mark-benign DOMAIN --reason ...`
  suppresses that domain. Every later message from it comes back with
  `suppressed: true`, its own score untouched, and the reason and analyst in the
  action line. `--unmark` removes it. Suppressions are counted in `--stats`, so a
  domain that keeps being suppressed is visible rather than silently quiet.
- **More than one feed.** Every finding carries the sensor it came from, and the
  counters are per sensor, so a gateway copy and a reported-mail mailbox land in
  one queue without being confused for each other.
- **Bounded state.** At most 50,000 domain profiles and 50,000 sender profiles,
  least-recently-seen evicted first; the state file is written atomically, and
  processed files are remembered by size and mtime so a restart does not
  re-report them.

```console
$ phishscope stream --dir /var/spool/reports --sensor reports \
    --dir /var/spool/gateway --sensor gateway \
    --url-feed feeds/suspicious-urls.txt \
    --state /var/lib/phishscope/state.json --jsonl findings.jsonl --follow
$ phishscope stream --state /var/lib/phishscope/state.json \
    --mark-benign partner-mailer.example --reason "known bulk sender" --analyst sam
```

**Measured on the committed gate pack** (300 real public messages: 150 phishing,
150 ham) at the shipped threshold of 47, `python3 scripts/measure_stream.py`,
23 Dec 2026:

| configuration | precision | recall | F1 | FP | FN |
| --- | ---: | ---: | ---: | ---: | ---: |
| static engine, no memory | 0.993 | 0.960 | 0.976 | 1 | 6 |
| plus per-domain and per-sender history | 0.967 | 0.987 | 0.977 | 5 | 2 |
| plus an analyst mark per domain | 0.967 | 0.987 | 0.977 | 5 | 2 |

Read that honestly: history moved four phishing messages up into the malicious
band and four ham messages down out of benign, so it bought recall with
precision and left F1 where it was. On a 300-message pack almost every sender is
new, which is exactly the case the novelty bonus is for and exactly the case it
over-fires in; the third row is identical because the one flagged ham domain
never wrote a second message, so there was nothing for a mark to suppress. The
suppression path is covered by `tests/test_stream.py` and its cost (phishing
suppressed by a wrong mark) is counted by the script on any stream where it
fires.


---

## Taking a finding into the SOC's own tools

A verdict that stays inside this tool is a verdict nobody acts on. `phishscope
export` turns one finding into the two formats a SOC already runs:

```console
$ phishscope export report.eml --format sigma --out rule.yml
$ phishscope export report.eml --format stix  --out bundle.json
```

- **Sigma.** One rule per finding, keyed on the evidence codes that actually
  fired, with the level taken from the verdict (malicious high, suspicious
  medium, benign low). Identifiers are derived from the message's own Message-ID
  and score, so re-exporting the same mail produces the same rule.
- **STIX 2.1.** A bundle with an indicator per observable that earned one - each
  flagged link host, the sender domain when it failed authentication, each
  scored attachment hash - plus a report that references them. Deterministic in
  the same way.
- **Validated against the finding, not just well formed.** `validate_sigma`
  checks the rule lists exactly the codes the analysis emitted and that its level
  matches the verdict; `validate_stix` checks required properties per object,
  STIX id shape, pattern shape and that every reference resolves inside the
  bundle. The CLI runs the validator and refuses to write an export that fails,
  so a rule that would not fire on the message it came from never leaves the
  tool. Both validators are tested against deliberately broken output as well as
  good output (`tests/test_export.py`).
- **MISP event.** `phishscope/misp.py` builds one MISP event per finding: an
  attribute per observable (flagged host, risky URL, attachment hash, sender when
  nothing else survived), the verdict as `threat_level_id`, and one tag per
  evidence code that fired, so the event carries the indicators and the reason
  for them. Every (type, category) pair is drawn from MISP's own vocabulary, and
  `scripts/check_misp_export.py` checks that against the matrix PyMISP ships.

**Interoperability, measured.** Over 25 real phishing messages committed as a
fixture set (`tests/fixtures/misp/`, hashes in its manifest): **25 events, every
one parsed by PyMISP, 35 attributes round-tripped with their type and category
intact, and every pair accepted by MISP's own `describeTypes.json` matrix** -
`python scripts/check_misp_export.py --require`, which CI runs and which fails
if PyMISP is absent rather than passing unmeasured. Point it at the full corpus
with `--pack data/pack` and the same check covers 50 messages and 62 attributes.

What that is not: an import into a live MISP instance. MISP needs a server and
none can run in this environment, so this is validation against MISP's own
library and type matrix, not an import. The README says so here and the CI step
says so in its name; when an instance is available, the import is the next step
and this paragraph changes with it.

## Where this sits beside the incumbents

Proofpoint, Mimecast and Microsoft Defender for Office already filter mail, and
this does not replace any of them. PhishScope is the triage layer an analyst
uses on a message that already arrived: it parses the `.eml` itself, recomputes
the body hash, checks SPF, DKIM and DMARC from the headers it can see, extracts
and scores every link, and gives one verdict with the evidence codes behind it.
What it publishes that a mail gateway does not: precision 0.968 and recall
0.9182 on 5,112 held-out messages with a 0.81% ham false-positive rate, the same
numbers on 582 modern legitimate messages it never saw, the cross-corpus cost
reported in both directions, and a MISP event per finding that PyMISP parses.


---

## Context on the domain behind the link

A URL flag says a link looks wrong; it does not say who registered the domain,
when, or whether it has ever had a certificate. `phishscope enrich` answers
those questions from free, keyless sources and records where each answer came
from and when:

```console
$ phishscope enrich report.eml --out context.json --cache ~/.cache/phishscope.json
```

- **RDAP** (`rdap.org`, which redirects to the registry's own server):
  registration and expiry events, registrar, nameservers, status.
- **Certificate transparency** (`crt.sh`): certificate count, earliest and latest
  `not_before`, issuers, distinct names. Best effort - crt.sh is slow and
  sometimes refuses, and a refusal is recorded as `unavailable` rather than
  retried into a timeout.
- **DNS**: A, NS, MX and TXT through the repository's own stdlib resolver.

Every lookup is cached on disk with a 24-hour TTL, `--offline` serves the cache
and says plainly when it has nothing, and enrichment never changes a verdict: it
is context attached to a finding. The committed example
([`docs/data/enrichment-samples.json`](https://github.com/Samrudh2006/PhishScope/blob/main/docs/data/enrichment-samples.json)) is a
live run on the flagged domain in the fixture: registered 2025-01-01, registrar
NameCheap, nameservers on `registrar-servers.com`, no A record, and
`certificates: unavailable` because crt.sh did not answer that minute - which is
what the file says rather than a number nobody measured.


---

## A second detection family: the page, not the string

Every other signal here reads a string. Phishing kits are copied, so the same
page comes back with a different host and an identical DOM. `phishscope/dom.py`
fingerprints the HTML body instead: the tag path sequence with depth, the form
shape (input types and names), and the visible text with digits and punctuation
collapsed, so a changed date or reference number does not break a match. A
message is compared with a bank of known-bad templates; the score blends
structural Jaccard with text containment, and the threshold (0.55) is fixed in
the module rather than tuned on the set it is measured against.

**Measured on the committed gate pack** (`python3 scripts/measure_dom.py`): the
bank is the first half of the pack's phishing messages (55 templates), the
evaluation set is the other 75 phishing messages plus all 150 ham.

| configuration | precision | recall | TP | FP | FN |
| --- | ---: | ---: | ---: | ---: | ---: |
| template similarity alone | 1.000 | 0.027 | 2 | 0 | 73 |
| the engine alone | 0.984 | 0.840 | 63 | 1 | 12 |
| engine or template | 0.984 | 0.840 | 63 | 1 | 12 |

The honest reading: on this corpus the family adds **nothing** - it caught no
phishing message the engine missed, and it now costs no false positive either. It
reaches 2 of 75 because template matching needs a copy of the same kit in the
bank, and 55 templates cover very little of the remaining phishing. A production
bank would be built from every message the queue has ever confirmed, which this
measurement cannot simulate without leaking the evaluation set. The threshold
sweep in `eval/results/dom_templates.json` shows what moving the cut does, so the
single number above is not the whole story.

**It used to read 0.950 precision at 0.253 recall, and most of that recall was a
bug.** Building campaign grouping (below) surfaced a 2002 newsletter and five
2026 phishing kits grouped as one campaign on an identical "kit" fingerprint.
The cause: when the HTML walker finds no visible text, a body reduces to a tag
skeleton, and two unrelated mails then share a skeleton. Structure alone carries
0.6 of the similarity score, which is over the 0.55 threshold, so two stubs
matched. `similarity()` now scores 0 against any template with no text, which
took the family from 19 hits to 2 - so 17 of those 19 were skeletons, not copied
pages, and the one false positive the family contributed was a skeleton too.
Every number in the table above is `eval/results/dom_templates.json` after that
fix. A measurement that flatters a feature is worth re-taking.


---

## One wave, one incident: campaign grouping

A queue of reported mail is not a list of independent messages. One wave sends
the same page, the same attachment or the same subject line from a rotating set
of hosts, so an analyst who works message by message works one campaign thirty
times. `phishscope/campaign.py` derives campaign keys from the evidence the
analyser already produced, and groups the messages that share one:

| key | what it names |
| --- | --- |
| `kit:<template key>` | the same HTML body, from the DOM fingerprint above |
| `file:<sha256>` | the same attachment bytes |
| `path:<path template>` | the same non-tracker URL path, with per-send ids collapsed |
| `subject:<stem>` | the same subject once reply markers, dates and reference numbers are removed |

The first three group on their own: each names something that had to be copied
from one wave to the next. The subject stem is weak - "Notification of Limited
Account Access" belongs to more than one wave - so a subject match only counts
inside one sender domain. `phishscope cluster <dir>` prints the campaigns and
`--json` emits them; the grouping is computed from the messages given to it,
nothing is fetched, and no campaign list ships with the tool.

**Measured** (`python3 scripts/measure_campaigns.py`, `eval/results/campaigns.json`):

| corpus | messages | campaigns | in a wave of 2+ | largest |
| --- | ---: | ---: | ---: | ---: |
| gate pack (150 phishing + 150 ham, committed) | 300 | 271 | 46 (15.3%) | 9 |
| phishing_pot, first 6,000 in repository order | 6,000 | 5,235 | 1,255 (20.9%) | 29 |

On phishing_pot, 224 of those messages sit in 71 campaigns grouped by a copied
artefact (the same page, file or URL path) and 1,031 sit in 419 campaigns grouped
by subject and sender only. The largest campaign is 29 messages sharing one kit.

**What it costs, counted the same way.** Grouping mail that is not one wave is the
failure to watch, so it is measured rather than argued: no campaign in the gate
pack holds both a phishing and a ham message (0 of 271), and grouping the 150 ham
messages on their own gives 128 campaigns with 33 messages in a "wave" of two or
more - those are mailing-list threads, and that is the honest floor for a key
built on subject lines. The measurement also found two degenerate keys, both now
removed: a structural skeleton used as a kit fingerprint (it merged a 2002
newsletter with five 2026 kits) and the SHA-256 of an empty attachment part (it
merged 35 phishing_pot messages into one campaign).

---

## Nightly regression gate

`.github/workflows/nightly.yml` runs every night at 02:17 UTC and fails the build
when the measured numbers drop. `scripts/nightly_regression.py` scores the
committed gate pack, compares precision and recall with
`eval/results/nightly_baseline.json`, and exits non-zero on any drop; the
baseline records the engine fingerprint it was measured with, so re-baselining
is a deliberate commit rather than something that happens when a rule quietly
stops firing. `tests/test_nightly_regression.py` proves the gate fails: it
raises the baseline and asserts a non-zero exit.

**What the nightly covers, and what it does not.** It covers the 300-message
gate pack that lives in this repository (150 phishing, 150 ham, real public
mail). It does **not** cover the 5,112-message held-out split: that corpus is
about 200 MB of third-party downloads and would make the job depend on three
external servers every night. A green nightly means the numbers on this pack
held, not that the headline numbers held, and the baseline file says so in its
own `note` field.


---

## Streaming at corpus scale, and what the analyst mark costs

`python3 scripts/measure_stream_corpus.py` streams every corpus source present
under `data/raw` in the order the messages were sent, and runs the three
configurations over it. Measured 23 Dec 2026 on **10,605 real messages**
(Nazario phishing mailboxes, 4,644 phishing; SpamAssassin easy_ham, easy_ham_2,
hard_ham, spam and spam_2, 5,961 ham and spam), after de-duplication:

| configuration | precision | recall | F1 | suppressed | of those phishing | peak RSS | throughput |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| static engine, no memory | 0.907 | 0.913 | 0.910 | 0 | 0 | 111 MB | 427 msg/s |
| plus per-domain and per-sender history | 0.839 | 0.935 | 0.885 | 0 | 0 | 113 MB | 423 msg/s |
| plus an analyst mark per domain | 0.880 | 0.739 | 0.803 | 2,577 | 524 | 114 MB | 424 msg/s |

What this is and is not. It is a scale measurement of the streaming path: ten
thousand messages through one process, state bounded at 50,000 domain and 50,000
sender profiles (1,747 domains and 4,527 senders were actually tracked), peak RSS
flat at about 113 MB, and 425 messages a second. It is **not** a larger corpus
than the 16,786-message benchmark: phishing_pot is missing from this run because
its repository tarball is over 1.3 GB and did not finish downloading, so the
positives here are the older Nazario set. The headline numbers above are not
comparable with the 5,112-message held-out split and are not offered as such.

Two results worth reading carefully.

**History buys recall and costs precision.** At 10,605 messages the per-domain
adjustment lifted recall by 2.3 points and dropped precision by 6.8: the novelty
bonus fires hardest at the start of a stream, when every sender is new, and this
corpus is nearly all first contact. F1 is worse than the static engine. That is
the opposite of the 300-message gate-pack result, which is why both are published.

**A per-domain benign mark is powerful and dangerous.** With an analyst marking a
domain benign whenever its first flagged message turned out not to be phishing,
the mark suppressed 2,577 later messages - and 524 of them were phishing. A
domain can send ordinary mail and then be compromised, or carry a newsletter and
a credential phish in the same week. The engine therefore withholds a
suppression when the message carries its own evidence of a false identity: if the
mark's domain is set, but the message fails SPF, DKIM or DMARC (or asks for
credentials, or lands on a lookalike host) and scores in the malicious band, it
stays visible as a suspicious alert with `suppression_withheld: true` and an
action line that names the mark. On this corpus that kept 485 phishing messages
visible that the mark would have silenced; recall at the malicious threshold is
unchanged at 0.739 because those alerts land in the suspicious band rather than
the malicious one, and that trade is stated rather than smoothed over.


---

## Measured results

Everything below comes from files in this repository. Nothing is estimated.

**PhishScope** is an open source phishing email analyzer you can point at a reported message: it acts as an SPF, DKIM and DMARC checker against what the receiving server recorded, extracts and scores every link and attachment, and turns that into an explainable phishing verdict instead of a bare label. The workflow it is built for is .eml phishing triage - a queue of reported mail, an analyst, and a ticket that says why.

**Facts page:** [samrudh2006.github.io/PhishScope/facts.html](https://samrudh2006.github.io/PhishScope/facts.html) - what it does, what was measured and on what, what it does not do, and how to reproduce. Machine-readable summary: [llms.txt](https://samrudh2006.github.io/PhishScope/llms.txt).
**False positives per flag:** [`docs/FALSE-POSITIVES.md`](https://github.com/Samrudh2006/PhishScope/blob/main/docs/FALSE-POSITIVES.md) - every URL flag with how often it fires on the 300 phishing URLs and the 300 top-100k domains, so the aggregate 54.3% at 1.0% can be read flag by flag.

**Corpus** (`docs/DATASET.md`; the per-message manifest is generated into `eval/corpus_manifest.json` by `phishscope build-manifest` and committed beside the packs it describes): 16,786 real messages after de-duplication.

| Source | Messages | Label | Licence |
| --- | ---: | --- | --- |
| [phishing_pot](https://github.com/rf-peixoto/phishing_pot) | 5,995 | phishing | see repo |
| [Nazario phishing corpus](https://monkey.org/~jose/phishing/) | 4,250 | phishing | CC-BY-4.0 |
| [SpamAssassin public corpus](https://spamassassin.apache.org/old/publiccorpus/) — easy_ham, easy_ham_2, hard_ham | 4,114 | ham | Apache-2.0 |
| [Apache public list archives](https://www.apache.org/foundation/public-archives) — 2024-2026 mailing-list mail, `modern_ham` | 582 | ham | ASF Public Forum Archive Policy (published without conditions; copyright stays with senders) |
| SpamAssassin public corpus — spam, spam_2 | 1,846 | spam | Apache-2.0 |

Split: **11,674 dev / 5,112 test**, grouped by (registrable From domain, first six words of the normalised subject) so campaign variants cannot sit on both sides. Weights are fitted on dev only (`scripts/fit_weights.py`), frozen into `phishscope/weights.json`, and the test split is scored once (`scripts/report_eval.py`).

Two test row sets appear in this README and they are not the same set. **5,112** is the full held-out split today, including the 191 `modern_ham` rows. **4,921** is the same split without `modern_ham` - the row set the TF-IDF baseline in the comparison section was fitted and scored on. The comparison table therefore quotes PhishScope on the 4,921 rows too, so both columns describe the same messages; the measured-results table above uses all 5,112.

**Held-out test split, threshold 50.** 50 is the cutoff the shipped verdict actually uses: scores are integers, the model threshold is 49.5, so a message flags from `ceil(49.5)` = 50 upward. Every value below is a field of `eval/results/metrics.json` under `test_pooled` (the cutoff is `test_pooled.threshold`), and `phishscope.evaluate.flag_threshold` is the single place that turns the model's float threshold into that integer, used by the evaluator, the charts and the console.

| Metric | Value |
| --- | ---: |
| Messages (`test_pooled.n`) | 5,112 (3,094 phishing, 1,475 ham, 543 spam) |
| Precision (`test_pooled.precision`) | 0.968 |
| Recall (`test_pooled.recall`) | 0.918 |
| F1 (`test_pooled.f1`) | 0.942 |
| Accuracy (`test_pooled.accuracy`) | 0.932 |
| ROC AUC (`test_pooled.roc_auc`) | 0.971 |
| Ham false-positive rate (`test_pooled.ham_false_positive_rate`) | 0.81% (12 of 1,475) |
| Spam caught at the phishing threshold (`test_pooled.spam_detection_rate`) | 15.1% |

Spam detection is low by design: PhishScope triages phishing, and most of the 2003-era bulk spam in that corpus is advertising, not credential theft. It is reported rather than hidden.

**Why 50 and not a rounder number.** The cutoff is not chosen by taste; it is the model's own decision boundary. `phishscope/weights.json` sets the malicious threshold to 49.5, scores are integers, and `flag_threshold` takes the ceiling, so a message flags from 50 upward. The table below is the measured cost of moving it, on the same held-out test split. 45, 50 and 55 are rows of `eval/results/sweep_test.csv`; the shipped cutoff is 50, which the sweep measures exactly and `eval/results/metrics.json` carries.

| Threshold | Precision | Recall | F1 | Source |
| ---: | ---: | ---: | ---: | --- |
| 45 | 0.916 | 0.959 | 0.937 | `eval/results/sweep_test.csv` |
| **51 (shipped)** | **0.968** | **0.918** | **0.942** | `eval/results/metrics.json` `test_pooled` |
| 55 | 0.973 | 0.887 | 0.928 | `eval/results/sweep_test.csv` |

Moving the cutoff up buys precision in small steps and costs recall in larger ones: 47 to 50 is +1.1 points of precision for -1.7 points of recall, which is the wrong trade for a triage queue where a missed phish costs more than a held message. An earlier version of the two charts in this repository labelled the shipped cutoff 52; no committed measurement supports 52, the product never applied it, and the charts now read the cutoff from the model instead of carrying a literal.

![Recall and precision by source](https://raw.githubusercontent.com/Samrudh2006/PhishScope/main/docs/img/chart-per-source.png)

![Threshold trade-off](https://raw.githubusercontent.com/Samrudh2006/PhishScope/main/docs/img/chart-sweep.png)

![Score distribution](https://raw.githubusercontent.com/Samrudh2006/PhishScope/main/docs/img/chart-scores.png)

**Per-source recall** (`eval/results/per_source_test.csv`): phishing_pot 0.951, Nazario #0 0.824, #1 0.855, #2 0.827, #3 0.925, 2005 0.500. Each of those is a proportion over its own slice, and the slices run from 1,721 messages to 8, so the 95% interval (Wilson) sits beside every one on the facts page and in the CSV. The smallest is the one to distrust: nazario_2005's 0.500 is 4 of 8 messages, 95% CI 0.215 to 0.785, which is reported and not argued from. On the ham side: `easy_ham` 0.53%, `easy_ham_2` 0.22%, `modern_ham` 1.05% (2 of 191 held-out 2024-2026 list messages), `hard_ham` 7.14% (95% CI 3.1% to 15.7%, 5 of 70). The `modern_ham` slice is real modern mail, but it is mailing-list mail: no public, licence-clear corpus of modern *consumer* mail (receipts, shipping, account alerts, brand marketing) exists, so that slice cannot be measured yet. The `hard_ham` slice is still the weakest: 5 of 70 messages (7.14%) score above the malicious line, down from 42.9% once the modern slice was in training. That is a **rule problem, not a threshold choice**: those messages are pre-TLS newsletters whose only risk evidence is link volume and plain `http://`, and the engine has no signal that says "bulk marketing". Raising the threshold would not separate them without also losing phishing recall. The planned fix is an era-aware link score plus a newsletter classifier, listed in the roadmap; it is not fixed here because every attempt so far traded recall for it.

**Cross-corpus check** (`eval/results/cross_corpus.json`) — fit on one corpus, score another:

| Direction | Precision | Recall | F1 | ROC AUC [95% CI] |
| --- | ---: | ---: | ---: | ---: |
| phishing_pot → Nazario | 0.911 | 0.430 | 0.585 | 0.868 [0.855, 0.882] |
| Nazario → phishing_pot | 0.899 | 0.518 | 0.657 | 0.776 [0.758, 0.791] |

Resampling each test set 2,000 times (seeded, `scripts/cross_corpus.py`, with the cutoff held at the one fitted on the training corpus and never retuned inside a resample) puts the AUCs where the table says: the two intervals do not overlap, so the gap is a property of the corpora and not of the sample. The operating-point numbers carry more uncertainty than their two decimals suggest: 22.4% and 5.8% recall at 1% false positives.

The two directions fail differently, and `scripts/calibration.py` measures which is which (`eval/results/calibration.json`). phishing_pot -> Nazario is an operating-point problem: ranking is stronger (AUC 0.868, 22.4% of the Nazario phishing caught at 1% false positives), but its scores sit lower at the median so a cutoff fitted on phishing_pot lands too high. Nazario -> phishing_pot is a ranking problem: AUC 0.776, 5.8% recall at 1% false positives, and the best F1 it reaches is 0.657, which means flagging nearly everything. `docs/METHOD.md` has the operating-point table, including the batch-quantile fix that recovers pot -> Nazario to 0.816 F1 and why it is not the default.

This is the honest limit of the tool: it is tuned for modern mail with HTML bodies, links and authentication headers. On 2005-2015 plain-text phishing it keeps precision but loses most of its recall.

---

## Comparison

The same test rows, two detectors (`eval/results/baseline_tfidf.json`, `eval/results/baseline_tfidf_cross.json`). The pooled baseline is fitted and scored on all **5,112** test rows (`baseline_tfidf.json` records `test_rows: 5116`, `train_rows: 11670`); each cross-corpus row records its own `train_rows` / `test_rows`. PhishScope's column is the same engine, re-scored after the link fixes.

| Setting | PhishScope F1 | PhishScope AUC | TF-IDF + logistic regression F1 | TF-IDF AUC | Source |
| --- | ---: | ---: | ---: | ---: | --- |
| Pooled test rows (5,112) | 0.942 | 0.972 | **0.999** | **1.000** | `eval/results/metrics.json` `test_pooled`; `eval/results/baseline_tfidf.json` |
| phishing_pot → Nazario | 0.585 | 0.868 | 0.003 | **0.989** | `eval/results/cross_corpus.json`; `eval/results/baseline_tfidf_cross.json` |
| Nazario → phishing_pot | 0.657 | 0.776 | **0.652** | **0.999** | `eval/results/cross_corpus.json`; `eval/results/baseline_tfidf_cross.json` |

![PhishScope vs baseline](https://raw.githubusercontent.com/Samrudh2006/PhishScope/main/docs/img/chart-comparison.png)

**And the body-only lead does not survive the corpus change.** The body view scores F1 0.988 within this corpus, which looks like vocabulary the engine is ignoring. Fitted on phishing_pot and scored on Nazario the body view ranks below chance (ROC AUC 0.410, F1 0.020); fitted the other way, the body view reaches F1 0.000 and the headers-and-body view reaches 0.509, which is the view the baseline ships with. Its strongest body tokens that survive a filter for words absent from the 581 modern messages are `paypal`, `ebay`, `chase`, `amazon`, `ebaystatic`, `webscr`, `mshtml`, `nowrap`, `dtd` - brand names and 2002-era HTML boilerplate. So it was measured and not shipped: `docs/METHOD.md` records why, and `eval/results/baseline_ablation.json` holds the numbers.

**Why the baseline wins, measured** (`scripts/baseline_ablation.py`, `eval/results/baseline_ablation.json`). The same TF-IDF + logistic regression, refitted on three views of the message, then asked to classify 2024-2026 legitimate list mail it never saw:

| View of the message | F1 | ROC AUC | `modern_ham` flagged as phishing | Source |
| --- | ---: | ---: | ---: | --- |
| Headers only | **1.000** | **1.000** | **96.0%** (558 of 581) | `eval/results/baseline_ablation.json` |
| Headers and body | 0.998 | 1.000 | 75.2% (437 of 581) | `eval/results/baseline_ablation.json` |
| Body only | 0.988 | 0.998 | 26.7% (155 of 581) | `eval/results/baseline_ablation.json` |
| PhishScope (rules + fitted weights) | 0.942 | 0.972 | **1.05%** (2 of 191 held-out) | `eval/results/metrics.json` `test_pooled` |

The three baseline rows are measured on the row set the ablation was fitted and scored on, and PhishScope's row is the shipped model on the full 5,112-row split, so the F1 column compares models while the last column compares each one against the modern mail it was handed.

The perfect score comes from the headers, not from understanding the message, and the tokens it leans on say why: its strongest ham features are `2002`, `jul 2002`, `spamassassin`, `taint`, `dogma`, `netnoteinc` - the dates and provenance of the 2002-2005 corpus - and its strongest phishing features are `example com`, `login`, `2005`, `2006`, `ms exchange`. It learned which decade a message came from. Handed real modern mail, the same model calls 75% of it phishing (96% if you give it only headers), while PhishScope flags 1.05% of held-out modern list mail. That is the difference the F1 column cannot show, and it is why the comparison is reported with this table rather than as a single number.

Read that table honestly: **the text baseline wins on this corpus.** PhishScope is a triage tool, not a classifier: it exists to tell an analyst *why* a message is risky (which header check failed, which link is a lookalike, which attachment carries a macro) and to keep that explanation attached to a calibrated 0-100 verdict, which a bag-of-words model cannot do. On a corpus where the two classes come from different decades, memorising vocabulary is easier than explaining evidence, and the table says so. On the pooled split a bag of words separates the classes almost perfectly (0.999 F1), and across corpora it ranks far better than PhishScope even when its fixed 0.5 threshold does not transfer (0.989 AUC, 0.003 F1). That is a fact about this corpus as much as about the models: 2002-2005 ham and 2026 phishing differ in vocabulary, formatting and era, so a model that memorises words looks brilliant. PhishScope's advantage is not the score, it is that every point is explained, that its thresholds are calibrated on a fixed 0-100 scale, and that it does not need the message text to be similar to anything it has seen.

**External check, kept separate.** The numbers above come from a corpus this project assembled. [docs/EXTERNAL.md](https://github.com/Samrudh2006/PhishScope/blob/main/docs/EXTERNAL.md) runs the link scorer against live public data: 300 URLs from the OpenPhish feed fetched 2026-12-23, against 300 domains from the Tranco top-100k. At the score-10 cutoff the product uses, it flags 54.3% of live phishing URLs and 1.0% of the top-100k sites (precision 0.982); at score 1 it reaches 86.3% recall at 6.3% false positives. The same change was priced on legitimate mail: over 2,432 ham messages with links, the share carrying at least one high-risk link went from 3.12% to 3.33%, and the pooled test-split ham false-positive rate fell from 1.36% to 1.22%. That is a URL-level result: it tests the link scorer, not headers or body, and it is never folded into the message-level figures. The whole message path is checked separately on corpora outside this project: CEAS 2008 (17,312 ham, 21,842 bulk spam) and the 3,332-message Nigerian Fraud / 419 corpus. At the threshold the shipped model uses, the tool calls 14.4% of the 419 corpus malicious, and 6.16% of that 2008 ham as well - so the fraud side works, and the discrimination between it and ordinary list mail is the weak part (precision 0.31 across the two sets). A four-marker language rule separates them far better: two of the four markers is 45% of the fraud corpus at 0.35% of the ham, precision 0.961, and fires on none of 251 real modern list messages. Those corpora come without header chains, so the authentication path is still untested against outside data; EXTERNAL.md says exactly what each number does and does not cover.

**SpamAssassin and rspamd are not measured here.** Neither could be installed in the environment this was built in (no root, no pip package, SpamAssassin needs Perl CPAN modules). `tools/compare_external.py` runs the same held-out split through `spamassassin`, `spamc` or `rspamc` when one of them is present: it prints a digest over every message's sha256 so both rows are provably on identical bytes, the mapping each tool's score goes through to become a verdict, a confusion matrix and the ham rate over ham alone for each row, and it exits 3 - cannot judge - rather than reporting a win by default when the other tool is not installed. No numbers for those two tools appear anywhere in this README, because inventing them would be worse than leaving the row empty.

---

## What it does not do

- **It carries no ATT&CK mapping.** The output is finding codes and a score, not techniques, and there is no technique-level signal in the code to map: inventing one would put a T-number on a claim nothing here measures. The finding codes are measured per family instead, in the results table above.
- **It does not fetch links or sandbox attachments.** Nothing in a message is opened, resolved or detonated. URL judgement is static and offline unless you pass `--dns`, which only queries SPF/DMARC/MX records for the sender domain.
- **It does not verify DKIM signatures cryptographically.** It recomputes the body hash and checks alignment and structure, but public-key verification needs a DNS lookup per signature; the receiver's own `Authentication-Results` is the authoritative verdict it reads.
- **It is not a spam filter.** Bulk advertising is not its target; the spam columns above show it.
- **It does not replace a gateway.** It is a triage layer for a human or for a queue.
- **Campaign grouping only groups what the evidence supports.** A message with no HTML body, no attachment and a generic subject is a campaign of one: 4,745 of the 6,000 phishing_pot messages measured are. Legitimate mailing-list mail groups into list threads rather than campaigns - 33 of 150 gate-pack ham messages land in a "wave" of two or more - which is why the ham-side number is published beside the phishing ones.
- **A message with nothing arguing for risk is never called suspicious.** The band comes from evidence, not from the corpus prior the fitted intercept carries. Measured cost on the held-out split: 62 of 5,112 messages changed band, 49 of them legitimate mail that is now benign, and 13 phishing messages that are now benign because they carry no evidence for risk either way - those sat below the flag cutoff of 50, so the queue never saw them either. `eval/results/ceiling_change.json` names them.
- **It reads a body only up to 400,000 characters per part, and it scores every link it finds.** A message carrying more links than fit in that is partly unread: of 10,000 links in a message built to be expensive, 7,589 were analysed and 2,411 were never read. Cost grows with links at about 0.058 ms per link in CPython, so a message with thousands of links costs seconds in the browser tab rather than milliseconds. No message in the held-out split is near that (`eval/results/url_cost.json`).
- **It has no modern ham corpus.** The negatives are 2002-2005 mail. That gap is why the cross-corpus rows are published next to the pooled ones.

---

## As a container, or as a CI step

```bash
docker build -t phishscope .
docker run --rm -v "$PWD/mail:/data:ro" phishscope scan message.eml
docker run --rm -v "$PWD/mail:/data:ro" -v "$PWD/out:/out" \
  phishscope scan message.eml --format json --report /out/report.md
```

The image is a Python base plus this package, runs as uid 10001, and carries the fitted
weights inside it - so it scores exactly what the published package scores, with nothing
to mount and nothing downloaded at run time. `--dns` is the only thing that reaches the
network and it is off by default. `.github/workflows/container.yml` builds the image on
every push, asserts the uid, asserts `weights.json` is inside it, runs the demo with
nothing mounted, and checks the exit code `--fail-on` produces.

For CI there is a composite action (`action.yml`):

```yaml
- uses: Samrudh2006/PhishScope@main
  with:
    paths: mail/
    fail-on: "80"
```

It triages every `.eml` under the path, writes a per-message table into the job summary,
exposes `messages` and `malicious` outputs, and fails the job when any message reaches
the floor. `action-selftest.yml` runs it on the sample and asserts the floor path
actually fails a step.

## Try it in one command

```bash
pip install phishscope
phishscope demo
```

`demo` triages a bundled bank phish (verdict malicious, 100/100, eight signals) and
then prints the paragraph that explains it - what raised the score, what argued the
other way, how much of the verdict rests on content alone, and what to do next. The
message ships inside the wheel, so it works in a fresh virtualenv with nothing to
fetch.

## On a learned model instead of the fitted weights: evaluated, not shipped

The engine scores with fitted weights in `weights.json` - a logistic model on the signal
set, fitted by `scripts/fit_weights.py` and measured on 5,112 held-out messages. AutoGluon
was evaluated as an alternative (`phishscope[ml]` was the proposed extra) and is not here.

The measurement that decided it was on the only labelled tabular task whose corpus is in
a repository: LogHawk's HDFS blocks, where AutoGluon Tabular reaches exactly the template
baseline's F1 0.6602 with the same 34 true positives and 35 misses, with or without the
baseline's own signals. That is one task, not this one, and it is not proof about
messages - which is the honest reason the integration was not shipped rather than a
number saying it is worse.

This repository's own corpus is not vendored (`data/pack` is fetched), so an
apples-to-apples AutoGluon run on the 5,112-message split would have to rebuild the pack
first. Until someone does that and reports a better F1 than 0.942 with a lower
false-positive rate than 0.81%, the fitted weights stay. `docs/METHOD.md` records how the
current model was fitted and what it was measured against.

## ATT&CK coverage, including what it does not cover

[`docs/ATTACK-MATRIX.md`](docs/ATTACK-MATRIX.md) is generated from a signal-to-technique
mapping (`docs/attack-mapping.json`), the held-out metrics and the URL corpus. Each
covered row names the function that produces the signal, and the generator fails when a
cited function no longer exists.

It draws the table on the boundary a message tool actually has: 2 covered rows
(the verdict; link analysis), 2 partial (attachments are inspected but never detonated;
impersonation is compared by name, not identity), and **6 techniques it does not cover** -
phishing for information, user execution by link or by file, domain acquisition,
spearphishing via a third-party service, and valid accounts - each with what it would
take. The measured column is filled from committed results only; a row with no committed
measurement prints `-` rather than an estimate.

## Start here if you are new: [`docs/WALKTHROUGH.md`](docs/WALKTHROUGH.md)

One shift, one message, start to finish - the commands in the order you would run
them, with real output, including the block that says what argued *against* the
verdict and the two failure modes (a high score on content alone, and a low score
on a message whose domain was never authenticated).

## Install

```bash
pip install phishscope
```

Standard library only, so the wheel has no dependencies to resolve. The console script is `phishscope`; the repository is at <https://github.com/Samrudh2006/PhishScope>.

`sbom.cdx.json` is a CycloneDX 1.5 document for the published package: the
component, its Python floor, its MIT licence, and an empty dependency list - the
claim a supply-chain review wants checked rather than taken on trust. It is
generated by [`scripts/build_sbom.py`](scripts/build_sbom.py), validated as it is
written by the official CycloneDX schema validator (`cyclonedx-python-lib`,
strict JSON, 1.5), and carries no timestamp, so the same source produces the same
bytes and `--check` can prove the committed file is not stale. CI runs the check;
the publish workflow regenerates the file and attaches it to the release.

## Quickstart

```bash
git clone https://github.com/Samrudh2006/PhishScope && cd PhishScope
python3 -m phishscope scan docs/samples/huntington-bank-phish.eml   # no install needed
```

The module form works from the checkout with nothing installed. If you want the `phishscope`
command itself, install into a virtual environment - a `--user` install puts the script outside
your PATH, and the bare name then resolves to the `phishscope/` directory in the checkout and
fails with "Permission denied", which reads like a broken tool rather than a PATH problem:

```bash
python3 -m venv .venv && . .venv/bin/activate && pip install -e .
phishscope scan docs/samples/huntington-bank-phish.eml
```
```bash
phishscope scan suspicious.eml                       # text triage report
phishscope scan suspicious.eml --format json          # machine-readable, URLs redacted
phishscope scan suspicious.eml --format markdown --report ticket.md

**URLs in the JSON, and what reaches a case queue.** A reported link often carries a live
credential in its query string or its path. The text and markdown reports show the host only.
The JSON payload, which is also exactly the body `--post` sends to a case queue, keeps the URL
with the values of credential-named query parameters (`token`, `session`, `signature`, `code`
and the like) and token-shaped path segments replaced by `[redacted:N chars]`, and counts what
it replaced in `url_redactions`. Everything else is kept, because the parameter shape is what
an analyst compares across cases. `--include-raw-urls` writes the strings as received.
phishscope scan suspicious.eml --dns                  # add live SPF/DMARC/MX checks
cat suspicious.eml | phishscope scan - --fail-on 70    # exit 1 when malicious (CI gate)
phishscope scan-dir corpus/ --out triage.csv           # batch
```

Check the published predictions against a fresh scoring, once the pack exists - a sample by
default, and every message it reads is named if it disagrees (exit 3 means there is no pack here,
which is not a pass):

```bash
python3 scripts/reproduce_scores.py                 # 200 messages, seed 20261231
python3 scripts/reproduce_scores.py --sample 2000
```

Reproduce the evaluation (needs the corpora downloaded, see `docs/DATASET.md`):

```bash
python3 scripts/pack_corpus.py --data-dir data/raw --out data/pack
```
```bash
python3 scripts/score_pack.py --pack data/pack --cache eval/results/scores.jsonl
python3 scripts/fit_weights.py --scores eval/results/scores.jsonl --out phishscope/weights.json
python3 scripts/report_eval.py && python3 scripts/cross_corpus.py
python3 scripts/baseline_tfidf.py && python3 scripts/baseline_tfidf.py --mode cross
python3 scripts/make_figures.py
```

Serve the console locally:

```bash
make site && make serve   # http://localhost:8000
```

---

## Architecture

![Pipeline](https://raw.githubusercontent.com/Samrudh2006/PhishScope/main/docs/img/architecture.svg)

| Module | Responsibility |
| --- | --- |
| `phishscope/eml.py` | Raw header block parsing (unfolding, duplicates, RFC 2047), MIME walk, attachment inventory |
| `phishscope/auth.py` | SPF/DKIM/DMARC results, body-hash recomputation, alignment and identity consistency |
| `phishscope/urls.py` | URL harvesting from HTML, text and headers, plus per-URL reputation checks |
| `phishscope/attachments.py` | Magic-byte sniffing, double extensions, macros, archive inspection, hashes |
| `phishscope/content.py` | Display-name spoofing, phrase families, HTML tricks, link hygiene |
| `phishscope/scoring.py` | Evidence aggregation, fitted weights, verdict bands, contributions |
| `phishscope/report.py` | Text, Markdown and JSON rendering |
| `phishscope/cli.py` | `scan`, `scan-dir`, `eval`, `build-manifest`, `serve` |
| `docs/` | The static console (queue, live scan via Pyodide, replay, ticket export) |

The console is deliberately serverless: `docs/engine/` holds a copy of the Python package, Pyodide loads it in the browser, and the same `analyze_bytes()` entry point runs there.

Checked end to end, once: on 2026-12-28 the console was opened in a Chrome tab with no install, no account and no key, the bundled sample message was loaded and analysed, and it came back malicious 100 in 6 ms, with the engine ready 2.35 s after navigation on a cached runtime. On a browser that had never loaded the runtime, the first verdict took 4,529 ms from navigation including the runtime fetch - the cost of a stranger's first click. One message, one tab, one day - a spot check that the demo runs rather than a benchmark, recorded in `eval/results/console_browser.json` and guarded by `scripts/check_console_browser.py`, which re-analyses the same sample here and requires the same verdict and score.

What that costs, measured: the analyser times itself with `perf_counter` around every analysis, and the 92 real messages in the committed console capture took a median of 1.37 ms each (p95 3.84 ms, slowest 6.3 ms) under CPython on the machine that built the capture. Across the whole held-out split - the 5,112 messages the metrics are quoted on - the median is 1.59 ms, the 95th percentile is 19.66 ms, the 99th is 21.74 ms and the slowest message took 87.85 ms: the tail is about eleven times the median, which is the number a queue feels and a median hides. The browser runs the same engine under WebAssembly, which is slower, so that figure is a floor and not the console's speed; the console prints its own per-message time after every scan. `scripts/check_engine_speed.py` derives the number from the capture and `--check` fails when the file drifts from it.

---

## Tests and CI

```bash
pytest -q          # signal fixtures + precision gate
```

`.github/workflows/ci.yml` runs the suite on every push. Two kinds of test:

1. **Signal tests** (`tests/test_signals.py`): each evidence code has a real phishing fixture that must fire it and a real ham fixture that must not.
2. **Precision gate** (`tests/test_precision_gate.py`): scores a committed held-out pack and fails if precision or the ham false-positive rate drops below the numbers committed in `tests/gate.json`.

---

## Model choices, including the ones that lost

Every decision below was measured on the dev split, then confirmed once on the held-out test split.

| Choice | Measured effect on the test split | Shipped |
| --- | --- | --- |
| Re-ran the baseline ablation on the current corpus (4,925 -> 4,921 test rows; the difference is the dedupe) | headers-only flags 98.3% -> **96.0%** of modern list mail, headers+body 78.1% -> **75.2%**, body 27.2% -> **26.7%**; the three F1s are unchanged within rounding (1.000 / 0.998 / 0.988); pot->nazario body AUC 0.456 -> 0.410 | the figures moved because the corpus moved, not because a number was wrong - the earlier run was correct on the rows it had |
| Score mapping `LOGIT_SPAN` = 6 / 8 / 11 | F1 0.901 / 0.901 / **0.913**; ham false positives 2.7% / 2.6% / 3.2%; `hard_ham` false positives 38.6% / 37.1% / 47.1% | 11 - recall matters more for triage than the last 0.6% of ham |
| Global anchor rule (malicious needs an identity, auth, credential or attachment anchor) | precision 0.975, but recall fell 0.90 -> 0.62 | rejected |
| Anchor rule limited to bulk mail (`List-Unsubscribe` / `Precedence`) | ham false positives 3.7% -> 3.2%, `hard_ham` 56% -> 47% | shipped |
| Lexical density feature (phishing word list) | F1 0.913 -> 0.905, ham false positives up | built, excluded from the fitted weights |
| Era-aware `http://` scoring (plain http is not risk before 2016) | F1 0.913 -> **0.932**; cross-corpus phishing_pot -> Nazario F1 0.437 -> **0.626**, AUC 0.719 -> **0.927**; `hard_ham` false positives 47.1% -> 42.9% | shipped - the largest single gain |
| 2024-2026 ASF list mail added as negatives (`modern_ham`, 581 messages) | pooled F1 0.930 -> **0.952**; ham false positives 3.66% -> **1.83%**; `hard_ham` 42.9% -> **8.6%**; `modern_ham` itself 6.3% -> 6.8% (no gain); cross-corpus unchanged 0.626 / 0.249 | shipped - cuts `hard_ham` by four fifths but does not fix modern consumer-style mail |
| Four rule fixes for ordinary list mail (config-key hrefs are not links, filename anchor text is not a domain mismatch, concealed text needs substance to be a finding, provider image domains are not impostors, plain http to the sender's own domain is not risk) | pooled F1 0.952 -> **0.953**; ham false positives 1.83% -> **1.76%**; `modern_ham` 6.8% -> **5.8%** (13 -> 11 of 191); `hard_ham` unchanged 8.6%; cross-corpus pot->nazario 0.626 -> 0.619, nazario->pot 0.249 -> 0.242 | shipped - a small gain on modern mail, a small dip on cross-corpus, reported as measured |
| List-Id-aware sender of record (the list's own domain counts as the sender for link scoring) | `modern_ham` 5.8% -> **4.7%** (11 -> 9 of 191); ham false positives 1.76% -> **1.63%**; `hard_ham` unchanged 8.6%; pooled F1 0.953 -> 0.953 (flat); cross-corpus pot->nazario 0.619 -> 0.594, nazario->pot 0.242 -> 0.251 | shipped - helps the target slice, costs a little cross-corpus recall, both reported |
| Era-gated authentication absence (no SPF/DKIM/DMARC headers only counts as evidence in mail from 2016 on) | `modern_ham` 4.7% -> **2.1%** (9 -> 4 of 191); ham false positives 1.63% -> **1.36%**; recall 0.946 -> 0.944, F1 0.953 -> 0.952; cross-corpus unchanged 0.594 / 0.251 | shipped - a correctness fix for an era artefact, not a tuning win |
| Shape of the fitted weights: drop every code whose coefficient comes out negative instead of pinning it at zero | test precision 0.9302 -> 0.9220, recall 0.9476 -> 0.9434, F1 0.9388 -> 0.9326; but the 300-message gate pack falls to 0.927 recall against a 0.96 floor, and pooled legitimate mail flagged rises 1.36% -> 4.1% | rejected - a finding that reports a high-risk link and then subtracts from the score is indefensible in a ticket, but missing one phishing message in fourteen to fix it is worse; `--shape drop_negatives` reproduces it |
| Link-scorer fixes for free-hosting and kit URLs (free-host match by host suffix, brand-in-path no longer suppressed by a brand token in the host, credential wording in a subdomain label) | external URL check: recall 6.3% -> **54.3%** at an unchanged 1.0% benign false-positive rate (precision 0.864 -> **0.982**); ham messages carrying a high-risk link 3.12% -> 3.33%; pooled test F1 0.952 -> **0.952**, ham false positives 1.36% -> **1.22%**; cross-corpus pot->nazario F1 0.594 -> **0.613**, nazario->pot 0.251 -> 0.246 | shipped - the suffix match was a real bug: platform tenants were never tested against the free-hosting list |
## Roadmap

- **Modern ham.** Find or build a licensed modern legitimate-mail corpus; it is the single biggest measurement gap.
- **DKIM public-key verification** with a resolver cache, so signatures are verified rather than only structurally checked.
- **Redirect-chain expansion** behind an opt-in network flag, with the same evidence model so scores stay comparable.
- **A lexical model restricted to vocabulary that carries weight in both directions.** The
  unrestricted version is measured and not shipped: it reaches F1 0.988 inside phishing_pot,
  then ranks at chance across corpora (AUC 0.410, F1 0.020), and its strongest surviving
  tokens are brand names and the HTML boilerplate of one generation of phishing kits
  (`docs/METHOD.md`). What is untested is a lexical view built only from tokens that keep
  their weight in both directions.

---

## Data and licences

Corpora are downloaded, never vendored: phishing_pot (see its repo), Nazario (CC-BY-4.0, attribution in `docs/DATASET.md`), SpamAssassin public corpus (Apache-2.0). The repository ships only a 92-message capture for the replay tab and small fixtures for tests.

Code: MIT, see `LICENSE`.


## Before you commit

Every commit in this repository must be authored and committed by
Venkata Satya Samrudh Dwivedula <samrudhdwivedula12@gmail.com>, with no agent, bot or
tool name in either field. A fresh clone resolves whatever identity the environment
gives it, so set it once per clone:

    git config user.name "Venkata Satya Samrudh Dwivedula"
    git config user.email "samrudhdwivedula12@gmail.com"

`scripts/check_commit_identity.py` reads the last fifty commits, the identity the next
commit would use, and the pre-commit hook, and fails on anything that is not his. CI
runs it on every push.
