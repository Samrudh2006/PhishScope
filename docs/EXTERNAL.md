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
| Scored malicious (>=70) | 0.03% (5) | 0.0% (0) | 0.12% (4) |
| Scored suspicious or worse (>=40) | 14.9% | 18.9% | **64.6%** |
| Median score | 32 | 36 | 41 |
| Highest score seen | 78 | 68 | 76 |

Run: `python3 scripts/external_messages.py --ceas ... --nigerian ...`. Output:
`eval/results/external_messages.json`. No engine change was made in response to
any of these numbers.

### What it says

**The 419 corpus never reaches a malicious verdict.** 64.6% of it lands in the
suspicious band - an analyst queue at 40 would hold two thirds of these
messages - but only 4 of 3,332 cross the line at 70. The reason is visible in
the findings: the top codes are `suspicious_vocabulary` (2,673),
`reward_language` (1,852), `subject_caps` (1,470) and `urgency_language`
(1,214). Advance-fee fraud is all language. It has no lookalike domain, usually
no link, no attachment and no authentication failure, and the score is built
from evidence categories that are mostly absent. That is a scope boundary, not a
bug to patch by raising the language weights: the same weights decide phishing
recall on the corpora this project is measured on, and a 419 message is a
different crime from a credential-phishing page.

**The tool does not mistake bulk spam for phishing.** Zero of 21,842 spam
messages reach 70, and its highest score is 68. The spam that scores high is the
"your payment failed, update your details" shape, which is genuinely adjacent to
phishing; the rest stays under the suspicious line. A spam filter and this tool
would not agree, and they are not supposed to.

**The ham false-positive rate at the malicious line is 0.03%** - 5 of 17,312,
against a message-level corpus false-positive rate of 1.22% on the project's own
held-out ham. The five are 2008 IT-webcast and newsletter mail: the highest,
score 78, is `First Glance Webcasts: Solving the Top Five IT Security Audit
Issues`, flagged on `risky_url` (16), `credential_request` (7), `high_risk_link`
(4) and `suspicious_vocabulary` (7). Security-audit marketing reads like a
phishing lure because it uses the same words, and nothing in a headerless rebuild
tells them apart.

**The suspicious band is where the cost shows.** 14.9% of ordinary 2008 ham sits
at or above 40, and the single largest contributor is `fake_reply`, which fires
on 9,561 of the 17,312 - 55%. Most of that is an artefact of this measurement,
not of the engine: the rebuild has no `In-Reply-To` or `References` header, so a
genuine reply is indistinguishable from a forged one. Subtracting exactly the
`fake_reply` points (`without_fake_reply` in the JSON) moves the ham suspicious
rate from 14.9% to 14.3%, so the artefact is worth 0.6pp here - the band is
still wide. Anyone triaging with 40 as a queue cutoff on era-old list mail
should expect to clear about one message in seven.

## Is advance-fee fraud separable, or out of reach?

The section above reports that 419 / advance-fee fraud almost never reaches the
malicious line: 0.12% of 3,332 messages, with 64.6% in the suspicious band. The
open question was whether that is the tool's boundary or a gap. It is a gap.

The engine already computes the four language codes that describe 419 mail -
`reward_language`, `urgency_language`, `generic_greeting`, `subject_caps` - and
simply does not let them add up to a verdict. `scripts/measure_fraud_separation.py`
asks how many of the four a message needs, fitting on one half of each set,
testing on the other half, then testing on 250 real 2024-2026 Apache list
messages that took no part in choosing anything.

| Need | Fit: fraud | Fit: ham | Fit precision | Test: fraud | Test: ham | Test precision | Modern ham |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 1 of 4 | 83.7% | 6.22% | 0.722 | 81.4% | 6.38% | 0.711 | 3.2% |
| 2 of 4 | 46.9% | 0.37% | 0.961 | 45.0% | 0.35% | 0.961 | 0 of 251 |
| 3 of 4 | 17.0% | 0.02% | 0.993 | 14.6% | 0.00% | 1.000 | 0 of 251 |

Two of four holds up: 45% of the 419 corpus at 0.35% of 2008 ham, the same on the
half the rule was not fitted on, and nothing on modern mail. Three of four is
tighter still and costs nothing on either negative set.

So the honest answer is that a link-free, auth-free, language-only message can be
separated from legitimate mail by evidence this tool already collects. What the
engine does not do yet is say so: it leaves a 419 message at 41, "suspicious",
which is the same thing it says about a security newsletter. The planned change
is two-tier - name the pattern at two of four as advance-fee fraud, and let three
of four escalate - and it is not in the engine yet, because the scoring change
has to be measured against the project's own held-out corpus first and that corpus
is not on this machine. `eval/results/fraud_separation.json` is the measurement
it will be judged against.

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

Output: `eval/results/external_urls.json`, `eval/results/external_urls_rows.json`
(per-URL scores, so a rule change can be compared on the same URLs) and
`eval/results/ham_link_cost.json` (the same scorer on links that arrived in
legitimate mail, which is where path and label heuristics show their cost).
