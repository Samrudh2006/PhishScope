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

| Metric at threshold 10 | Value |
| --- | ---: |
| Phishing URLs flagged (recall) | 6.3% (19 of 300) |
| Benign URLs flagged (false-positive rate) | 1.0% (3 of 300) |
| Precision | 0.864 |
| Median URL score, phishing | 3 |
| Median URL score, benign | 0 |

Recall across the threshold sweep, with the benign false-positive rate beside it:

| URL score threshold | Phishing recall | Benign false-positive rate |
| ---: | ---: | ---: |
| 1 | 63.0% | 6.3% |
| 2 | 63.0% | 6.3% |
| 3 | 61.0% | 6.3% |
| 5 | 32.0% | 3.7% |
| 8 | 12.7% | 1.3% |
| 10 | 6.3% | 1.0% |
| 15 | 5.7% | 1.0% |
| 20 | 1.0% | 0.0% |

## What the result says

The link scorer is precise and blunt: at the cutoff the product uses it flags
6.3% of live phishing URLs and 1.0% of the
top-100k sites. Lowering the threshold to 1 (any URL flag at all) lifts recall to
63.0% at
6.3% false positives, which is the honest shape of
the signal: it separates, but weakly, because most live phishing URLs are plain
https URLs on compromised or free-hosting domains (`workers.dev`, S3 website
endpoints) where the URL alone carries no tell. The flags that do fire on the
phishing side are `no_tls` 128, `numeric_domain` 61, `long_host` 51, `brand_lookalike_host` 17, `credential_path` 12, `moderate_tld` 6; on the benign side `moderate_tld` 8, `suspicious_tld` 4, `random_domain` 3, `brand_lookalike_host` 3, `punycode` 1.

The gap is a scope boundary rather than a bug: catching those URLs needs
path-and-kit heuristics or URL reputation, neither of which a header-and-body
triage tool has. It is reported here because a URL feed is the only external
ground truth available without a data agreement.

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

Output: `eval/results/external_urls.json`.
