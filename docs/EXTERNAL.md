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

## What a message-level external check would need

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

What would work: a raw-message corpus with headers, e.g. CEAS 2008 or a TREC
spam-track release obtained under its agreement, or a donation of real reported
mail under a written licence.

## Reproduce

    curl -sL -o /tmp/openphish.txt https://openphish.com/feed.txt
    curl -sL -o /tmp/tranco.csv "https://tranco-list.eu/download/<list_id>/100000"
    python3 scripts/external_urls.py --phishing /tmp/openphish.txt --benign /tmp/tranco.csv

    python3 scripts/external_ham_links.py

Output: `eval/results/external_urls.json`, `eval/results/external_urls_rows.json`
(per-URL scores, so a rule change can be compared on the same URLs) and
`eval/results/ham_link_cost.json` (the same scorer on links that arrived in
legitimate mail, which is where path and label heuristics show their cost).
