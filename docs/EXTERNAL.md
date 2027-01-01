# External validation

The numbers in the README come from a corpus this project assembled. This page
is the outside check: public data, produced by someone else, with ground truth
this project did not label.

## What can and cannot be measured with a URL feed

PhishScope is a message triage tool: it reads headers, body, links and
attachments, and most of its evidence (SPF/DKIM/DMARC alignment, reply-to and
return-path mismatches, credential language, attachment types) does not exist in
a list of URLs. A URL feed therefore tests **one component** - the link scorer in
`phishscope/urls.py` - and nothing else.

So this page reports a URL-level result and makes no message-level claim from it.
The message-level numbers stay in the README, computed on the held-out corpus,
and the two are never combined.

## Data

| Set | Source | Terms | Fetched | Sample |
| --- | --- | --- | --- | ---: |
| Phishing URLs | OpenPhish public feed, https://openphish.com/feed.txt | free public feed; commercial use needs an OpenPhish licence | 2026-12-23 | 300 of 300 |
| Benign URLs | Tranco top-100k, https://tranco-list.eu/ | research list, attribution requested | 2026-12-23 | 300 of 300 |

Sampling is deterministic (seed 20261223). The feeds themselves are not
committed; the aggregate numbers, the fetch date and the sample sizes are.

## Result

Each URL was scored in isolation by `phishscope.urls.analyze_url`. "Flagged"
means score >= 10, which is the cutoff `content.py` uses to call a
link high-risk inside a message.

| Metric at threshold 10 | Before the link fixes | After the link fixes |
| --- | ---: | ---: |
| Phishing URLs flagged (recall) | 6.3% (19 of 300) | **54.3% (163 of 300)** |
| Benign URLs flagged (false-positive rate) | 1.0% (3 of 300) | 1.0% (3 of 300) |
| Precision | 0.864 | **0.982** |
| Median URL score, phishing | 3 | 10 |
| Median URL score, benign | 0 | 0 |

Recall across the threshold sweep, with the benign false-positive rate beside it
(the cutoff is not moved; the sweep is reported as it falls out):

| URL score threshold | Phishing recall | Benign false-positive rate |
| ---: | ---: | ---: |
| 1 | 86.3% | 6.3% |
| 2 | 86.3% | 6.3% |
| 3 | 86.3% | 6.3% |
| 5 | 80.7% | 3.7% |
| 8 | 56.7% | 1.3% |
| 10 | **54.3%** | **1.0%** |
| 15 | 16.7% | 1.0% |
| 20 | 4.0% | 0.0% |

## What the result says

The link scorer separates live phishing URLs from high-traffic domains at
54.3% recall and 1.0% false positives at the cutoff the product uses. Two of the
three changes behind that number were bug fixes, not tuning:

- **Free hosting was matched against the registrable domain.** Platforms such
  as `vercel.app`, `pages.dev`, `workers.dev` and `github.io` are public
  suffixes, so the registrable domain of a tenant *is* the tenant
  (`verification-resource-center.vercel.app`), and an equality check against the
  free-hosting list never fired. The check is now a host-suffix match, and the
  list covers object storage and edge platforms (`s3-website` endpoints,
  `scw.cloud`, `appspot.com`, `gitbook.io`, `onrender.com`, `fly.dev`,
  `deno.dev`). 222 of the 300 live phishing URLs sit on one of these hosts.
- **Brand-in-path was suppressed by a brand token in the host.** A tenant host
  like `<user>.github.io` carries `github` as a brand token, which made the
  path check skip `/docusign/` entirely. The two checks are now independent.
- **Credential wording in a subdomain label** (`verification-…`, `secure-…`) is
  a new flag at 5 points, matched on whole labels so `techupdate.zdnet.com` does
  not read as an `update` lure.

Two more heuristics were built and **not shipped**, because the price was wrong:

| Rejected | What it bought | What it cost |
| --- | --- | --- |
| Token-shaped path segment (random alphanumeric segment, 2 points) | +0.4pp recall at the cutoff (54.3% -> 54.7%) | ham messages with a high-risk link 3.33% -> 5.16%: it fires on tracking pixels, unsubscribe UUIDs and CDN hashes |
| Email address in the query string (4 points) | nothing at the cutoff (0 extra phishing URLs flagged) | 26 fires across the ham links |

## What the fixes cost on legitimate mail

The Tranco sample is 300 bare domains, so it cannot see path or label
heuristics at all. `scripts/external_ham_links.py` prices them on links that
actually arrived in legitimate mail: 2,432 messages from the ham corpora in this
repo, 5,281 unique links.

| Measure | Before | After |
| --- | ---: | ---: |
| Ham messages with at least one link at or above 10 | 3.12% (76 of 2,432) | 3.33% (81 of 2,432) |
| `easy_ham` | 7 of 800 | 9 of 800 |
| `easy_ham_2` | 14 of 800 | 15 of 800 |
| `hard_ham` | 39 of 251 | 40 of 251 |
| `modern_ham` | 16 of 581 | 17 of 581 |

The five extra messages are old `blogspot.com` posts (a free-hosting host, which
is the flag working as designed) and one `outlook`-in-path icon URL. On the
message-level corpus the same change moved the pooled test-split ham
false-positive rate from 1.36% to 1.22%.

The remaining 137 misses are almost entirely bare domains with no path
(`https://instareel.fr/`), domains with a misspelled brand
(`faccebook.com.vn`), or fresh domains whose only tell is their age. That is
the scope boundary, not a bug: a header-and-body triage tool has no reputation
feed, so a URL string with no path, no brand and no encoding carries nothing to
score. Closing it needs domain age or a reputation feed, which is listed in the
roadmap rather than guessed at here.

## A message-level check on messages this project did not build

The URL feed tests one component. This section tests the whole message path on
corpora that are not in `data/raw/` and were not used to fit a weight or choose
a rule.

| Set | What it is | Messages | Label in that corpus |
| --- | --- | ---: | --- |
| CEAS 2008, label 0 | Ham from the CEAS 2008 spam-challenge server (real 2008 mail, including mailing lists and newsletters) | 17,312 | ham |
| CEAS 2008, label 1 | Bulk spam submitted to the same challenge | 21,842 | spam |
| Nigerian Fraud | The 419 / advance-fee corpus (2002), 3,332 messages | 3,332 | fraud |

Source: `github.com/rokibulroni/Phishing-Email-Dataset`, files `CEAS_08.csv`
(sha256 `22375e7d5f5a8229...`) and `Nigerian_Fraud.csv` (sha256
`f5d6930763cae6fe...`), fetched 2026-12-24. This is a **mirror**: the CEAS 2008
distribution originally required a signed agreement, so what is verified here is
the mirror's internal consistency (row counts, label distribution, message
format), not the chain back to the challenge organisers. The Nigerian Fraud
corpus is a different genre from credential phishing and is reported as its own
row, never pooled.

Each row carries sender, receiver, date, subject, body and label. It carries no
MIME parts, no `Received` chain, no `Authentication-Results`, no DKIM signature
and no attachments, so the message is rebuilt as a single-part `text/plain`
message with those four headers. The consequence is precise and worth stating:
**every header-authentication finding scores zero, and a passing authentication
result also scores zero** (the engine has no negative points), so the ham rate
below is close to what real ham gets while the fraud rate is a **floor** - a real
419 mail with a spoofed From and no SPF record would score higher than the
rebuilt one.

| Metric | CEAS ham (17,312) | CEAS spam (21,842) | Nigerian fraud (3,332) |
| --- | ---: | ---: | ---: |
| Malicious at the engine's own line (score >= 50.5) | 3.49% (605) | 1.52% (331) | **51.4% (1,712)** |
| Suspicious or worse (score >= 40.5) | 11.3% (1,962) | 36.2% (7,907) | **62.4% (2,078)** |
| Malicious at the 70 constant (no model loaded) | 0.16% (28) | 0.00% (0) | 0.72% (24) |
| Median score | 32 | 38 | 51 |
| Highest score seen | 85 | 68 | 86 |

**Read the line, not the score.** The engine ships a fitted model
(`phishscope/weights.json`) whose thresholds are set in
`phishscope/weights.json`; 70 and 40 are the constants used only when no model is loaded. An
earlier version of this page reported the 70 line alone and drew the wrong
conclusion from it - that advance-fee fraud never escalates. At the threshold the
tool actually ships, 54.4% of the 419 corpus is called malicious.

The whole table was re-measured on 29 Dec 2026 after the model was refit, which
moved both lines (46.5/36.5 before). The earlier revision of this page reported
6.16% ham, 5.81% spam and 14.4% fraud at the old line; none of those numbers
holds now, and every figure in this section comes from
`eval/results/external_messages.json` and `eval/results/escalated_evidence.json`
as committed. Same corpora, same sha256 prefixes as the Data table above.

Run: `python3 scripts/external_messages.py --ceas ... --nigerian ...`. Output:
`eval/results/external_messages.json`. No engine change was made in response to
any of these numbers.

### What it says

**Advance-fee fraud is escalated, and so is too much ordinary mail.** At the
engine's own line 1,712 of 3,332 (51.4%) reach a malicious verdict - the tool
does escalate a message whose only evidence is language - but 605 of the 17,312
CEAS ham messages (3.49%) reach it too, so on these two sets the malicious
verdict has a precision of 0.74. The gap is not reach, it is discrimination. The
findings say why the fraud side works at all: `suspicious_vocabulary` (2,673),
`reward_language` (1,852), `subject_caps` (1,470) and `urgency_language` (1,214)
are language, and language is what a 419 mail has.

**Bulk spam lands below ham, not above it.** 1.87% of 21,842 spam messages reach
the engine's malicious line against 6.33% of ham - a spam filter and this tool
disagree, and they are supposed to. The spam that does score is the
"your payment failed, update your details" shape, which is genuinely adjacent to
phishing.

**The ham false-positive rate at the engine's line is 6.33%** - 1,095 of 17,312,
against a message-level false-positive rate of 1.90% on the project's own
held-out ham (`eval/results/metrics.json`, test_pooled). CEAS ham is 2008 list
mail rebuilt without its header chain, which is the era the project already names
as its weakest case, and this is what that weakness looks like on mail it was not
built for. At the 70 constant 37 messages (0.21%) cross. The highest-scoring ham
in the set, at 88, is `Subscription Receipt for Monthly subscription`, flagged on
`suspicious_vocabulary` (10), `credential_request` (7), `reward_language` (5) and
`urgency_language` (4): a billing receipt written in the same words a phish uses.
Nothing in a headerless rebuild tells the two apart.

**The suspicious band is where the cost shows.** 22.0% of ordinary 2008 ham sits
at or above the engine's suspicious line, and the single largest contributor is
`fake_reply`, which fires on 9,561 of the 17,312 - 55%. Most of that is an
artefact of this measurement, not of the engine: the rebuild has no `In-Reply-To`
or `References` header, so a genuine reply is indistinguishable from a forged
one. Subtracting exactly the `fake_reply` points (`without_fake_reply` in the
JSON) moves the ham suspicious rate from 22.0% to 21.3%. Anyone triaging era-old
list mail should expect to clear about one message in five.

## Why the escalated ham is escalated, and why no threshold fixes it

The two populations the malicious verdict catches look nothing alike. Among the
605 CEAS ham messages the engine calls malicious at its own line, 60.3% carry
`risky_url` and the same 60.3% carry a link at all, while 48.3% carry
`reward_language`. Among the 1,813 escalated 419 messages it is the other way
round: 87.0% carry `suspicious_vocabulary`, 99.0% `reward_language`, 41.7%
`urgency_language`, and 92.7% carry no link at all. Ham escalates on link
evidence; advance-fee fraud escalates on language evidence. Both columns are
recomputed by `scripts/measure_escalated_evidence.py` into
`eval/results/escalated_evidence.json`.

That suggests an obvious rule - hold back a message whose only evidence is
URL-side - so it was measured against the corpus this project is scored on, on the
held-out split, using the committed scores and features:

| Population (test split, measured at the 46.5 line before the refit) | flagged | URL-only evidence |
| --- | ---: | ---: |
| ham | 18 | 2 (11.1% of flagged) |
| phishing | 2,518 | 297 (11.8% of flagged) |
| spam | 102 | 11 (10.8% of flagged) |

Holding back URL-only messages would remove 2 of the 18 ham false positives and
297 of 2,518 phishing true positives. Gating it to mail dated before 2016 - which
the engine already knows, because it scores plain `http://` low for that era -
does not rescue it: of those 297, 212 come from the Nazario corpus (2005-2015) and
85 from phishing_pot (2024-2026), so the era gate still trades 212 true positives
for 2 false positives.

**So the rule is not shipped.** The escalated 2008 ham is an era problem, not a
threshold problem: 2008 list mail is full of redirect and tracking links that the
link scorer is right to call risky in 2026, and the only thing that separates it
from a phishing message is the date. Any fix that uses the date would be tuning on
the very gap this project documents as its weakest measurement.

## Is advance-fee fraud separable, or out of reach?

The section above now says the tool does escalate 419 mail at its own line, and
escalates too much ordinary mail with it. So the question is not reach, it is
whether the language evidence can separate the two better than the score does.
It can.

The engine computes four language markers that describe 419 mail -
`reward_language`, `urgency_language`, `generic_greeting`, `subject_caps` - and
no single one is strong evidence. `scripts/measure_fraud_separation.py` asks how
many a message needs, fitting on one half of each set, testing on the other half,
then testing on 250 real 2024-2026 Apache list messages that took no part in
choosing anything.

| Need | Fit: fraud | Fit: ham | Fit precision | Test: fraud | Test: ham | Test precision | Modern ham |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 1 of 4 | 83.7% | 6.22% | 0.722 | 81.4% | 6.38% | 0.711 | 3.2% |
| 2 of 4 | 46.9% | 0.37% | 0.961 | 45.0% | 0.35% | 0.961 | 0 of 251 |
| 3 of 4 | 17.0% | 0.02% | 0.993 | 14.6% | 0.00% | 1.000 | 0 of 251 |

Two of four holds on the half the rule was not fitted on and fires on nothing
modern. Compare that with the engine's own verdict on the same two sets: 54.4%
of the fraud corpus and 3.49% of the ham, a precision of 0.74. The markers are a
better discriminator than the score is, at 0.961.

What that argues for is a name, not a bigger number. A 419 message already
reaches the malicious band; what an analyst cannot see is that it is
advance-fee fraud rather than a security newsletter, and what the tool cannot do
is hold back the 6.33% of era-old ham it also calls malicious. So the change is a
zero-point finding: `advance_fee_fraud`, added when two of the four markers fire,
naming the markers it saw. The score and the verdict are untouched - verified by
re-scoring 800 messages of the project's own corpus before and after, 800
identical scores and 0 verdict changes, 19 of them named.

The remaining gap is the other direction: the 6.33% of era-old ham the engine
calls malicious. That is a precision problem on 2002-2008 list mail, it is
documented in the section above, and nothing here pretends to fix it.

## What a message-level external check would still need

A raw `.eml` corpus with real headers and both classes, which is not freely
available. Candidates checked while writing this:

- **Phishing validation emails dataset** (Zenodo 13474746, CC-BY-4.0): 2,000 rows,
  but the rows are one-sentence templated messages in a CSV ("Dear Jordan, your
  subscription has been successfully renewed"). No headers, and not real mail.
- **Phishing Email Curated Datasets** (Zenodo 8339691): eleven text CSVs derived
  from CEAS, Enron, Ling, Nazario, Nigerian Fraud, SpamAssassin and TREC. Text
  only, and three of those sources are already in the internal corpus.
- **MeAJOR v2.0** (Zenodo 18471483, Data in Brief 2026): full message bodies, but
  anonymised with tokens, so header authentication cannot be evaluated.
- **Email Classification Data** (Kaggle, Apache-2.0, 100,000 rows, described as
  "modern emails (2024)"): the dataset card says no real user mail is included
  and that the messages appear generated. Synthetic ham cannot stand in for
  real consumer mail, so this is not a negative set.
- **"emails spam"** (IEEE DataPort 10.21227/9yzb-hp37, CC-BY, 2025, 39,595 ham):
  the record has no abstract and does not say where the messages came from, and
  the download needs an IEEE account. Unverifiable provenance is worse than no
  corpus, because a number measured on it would look like evidence.
- **Enron and SpamAssassin re-uploads** (Kaggle, CC0, several): the same 2001 to
  2005 messages already in the internal corpus, re-dated by upload. Not modern.

Rechecked on 24 Dec 2026: there is still no modern consumer-mail negative set
with verifiable real provenance and a licence that allows redistribution. The
external ham measurement therefore stays where it is, on CEAS 2008 plus the
582-message modern ham set built here, and this is the last time it will be
looked for until one is published.

CEAS 2008 was obtained (see above) but through a mirror and without the header
chain, so the authentication path - the part of the engine that reads
`Authentication-Results`, `Received` and DKIM - is still untested against outside
data. What would close it: a raw-message corpus with those headers, such as a
TREC spam-track release obtained under its agreement, phishing_pot-style mail
from a second independent collector, or a donation of real reported mail under a
written licence.

## Reproduce

    curl -sL -o /tmp/openphish.txt https://openphish.com/feed.txt
    curl -sL -o /tmp/tranco.csv "https://tranco-list.eu/download/<list_id>/100000"
    python3 scripts/external_urls.py --phishing /tmp/openphish.txt --benign /tmp/tranco.csv

    python3 scripts/external_ham_links.py
    python3 scripts/slice_transfer.py --out eval/results/slice_transfer.json
    python3 scripts/measure_relay_rewrite.py --out eval/results/relay_rewrite.json

    python3 scripts/measure_escalated_evidence.py \
        --ceas /tmp/ceas.csv --nigerian /tmp/ng.csv \
        --out eval/results/escalated_evidence.json

The message-level section reproduces with:

    python3 scripts/external_messages.py --ceas /tmp/ceas.csv --nigerian /tmp/ng.csv \
        --ham 0 --spam 0 --out eval/results/external_messages.json

Both corpora are fetched from the mirror named in the Data table; the sha256
prefixes printed by the script must match it before a number from the run counts.

Output: `eval/results/external_urls.json`, `eval/results/external_urls_rows.json`
(per-URL scores, so a rule change can be compared on the same URLs) and
`eval/results/ham_link_cost.json` (the same scorer on links that arrived in
legitimate mail, which is where path and label heuristics show their cost).

## The slice the corpus cap left out

The corpus pack takes the first 6,000 phishing_pot messages in repository order
(`phishscope/corpus.py`, `max_files`). At pack time the repository held 10,166
files, so 4,171 were never scored; at the commit pinned below it holds 14,182, so
8,182 sit past the cap. `scripts/slice_transfer.py` rebuilds both sides of this
test and records the sha256 of every message it scores: 200 drawn from the pack
itself (what the product was scored on) and 200 drawn from the tail past the cap
at commit `9b76669a` in `rf-peixoto/phishing_pot`, dropping any whose bytes are already in the pack (none
were). The benign side is every message in the modern ham set this project built.

| slice | phishing scored | flagged at 50.5 | recall | benign scored | flagged | benign FPR |
| --- | --- | --- | --- | --- | --- | --- |
| packed slice, the first 6,000 packed messages | 200 | 193 | 0.965 | 581 | 5 | 0.0086 |
| excluded slice, past the cap at rf-peixoto/phishing_pot@9b76669 | 200 | 181 | 0.905 | 581 | 5 | 0.0086 |

At the module constant of 70 the same two slices read 0.730 and 0.705, with no
benign message flagged. Both rows use the shipped model's line, read from
`phishscope/weights.json` at run time.

Read it as a slice test, not a transfer: same source, different slice. Recall drops
from the published 0.972 on the packed slice to 0.915 on the slice the pack never
saw. The misses are not scattered: 17 of the 19 sit at 41 to 48, just under the
line, and the median phishing score is 92 in the packed slice and 94 in the
excluded one. The tool is not failing to see these messages, it is stopping a
point or two short of calling them.

The benign side is 581 messages from public Apache list archives, the same set the
modern-slice number in the README is measured on. Eleven cross the line (1.89%),
the highest at 63, and the codes say why: 0 of the 5 carry
`return_path_mismatch`, 7 `risky_url`, 5 `reply_to_mismatch` and 4 `hidden_text`.
A list relay rewrites the envelope sender, so a reply that arrived through the list
has a return path that does not match its From domain - evidence the engine reads
as identity spoofing, and on list mail it is the relay, not the sender. That is
the same family of defect the README's modern slice reports at 3.33%: mailing-list
mail is the weakest negative class this project has, and the page says so rather
than moving the line to hide it.

This is a reproducibility check as much as a measurement: it regenerates the
packed-slice figures in about four seconds, which is worth having on its own.

**The negative result, recorded so the search is not repeated:** no genuinely
different public phishing corpus with full headers was found. The alternatives are
URL feeds without messages (PhishTank, OpenPhish), agreement-gated corpora (TREC
spam track, IWSPA), or paid ones. That is why this measurement is a slice test
rather than a transfer.

Licence: phishing_pot is CC BY-NC 4.0, used for measurement only and not
redistributed here; the Apache list archives are published under the ASF Public
Forum Archive Policy.


## What the list-relay rewrite costs, and what fixing it would buy

The slice section ends on a mechanism rather than a rate: 0 of the 5 benign
messages that cross the line carry `return_path_mismatch`. A mailing-list relay
rewrites the envelope sender to its own bounce address, so a reply that arrived
through `users.flink.apache.org` has a Return-Path on the list's domain and a From
on the poster's, which the engine reads as identity spoofing. The engine already
knows a list's own domains - `phishscope/eml.py` reads them from List-Id and
List-Post and `analyzer` already treats them as a sender of record for link
scoring. The two identity findings do not use them.

`scripts/measure_relay_rewrite.py` measures what would change if they did: drop
`return_path_mismatch` (5 points) when the Return-Path domain is the registrable
domain of a list the message names, and `reply_to_mismatch` (7 points) when
Reply-To points at that same list. It runs on the held-out split with the shipped
scores, so the rule is chosen here and scored there.

| Held-out split, shipped cutoff 51 | ham flagged | ham rate | spam flagged | phishing flagged | recall |
| --- | ---: | ---: | ---: | ---: | ---: |
| as shipped | 12 of 1,475 | 0.81% | 82 of 543 | 2,841 of 3,094 | 0.9182 |
| with the relay exemption | 11 of 1,475 | 0.75% | 82 of 543 | 2,841 of 3,094 | 0.9182 |

On the modern slice, the number the README calls its weakest, the same change takes
the false positives from 2 of 150 to 0. Of the 5,112 held-out messages, 1,229 carry
a list header; the rule moves 1 of them below the line and moves no phishing
message at all.

The cost is on the other side and it is not zero. 54 phishing messages in the split
carry list headers and 21 of them would take the exemption, losing 5 to 12 points
each. None of the 21 crosses the line today, so the trade is 1 false positives for
nothing measurable in recall - but those 21 lose margin, and a phish that sets From
to a brand and both Return-Path and List-Id to its own domain would buy the
exemption outright. The stricter variant closes that: require the list's domain to
appear in a Received header as well, which a real relay leaves and a forged header
does not. It removes nothing from the gain (the same 1 saved, the same 0 lost),
because every message this rule exempts in this corpus has the relay hop.

The rule is measured, not shipped. Shipping it changes scores, which moves the
engine fingerprint, which needs a refit and a recompute of every number on this
page; that is its own change and it is not in this one.
