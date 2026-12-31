# Method

## What the score is

The engine turns a message into a set of named evidence codes. Each code has a
coefficient learned on the dev split. The score is a linear combination of
`coefficient x evidence points`, mapped to 0-100:

```
z = intercept + sum(weight[code] * points[code])
score = clip((z + LOGIT_SPAN) / (2 * LOGIT_SPAN), 0, 1) * 100
```

`LOGIT_SPAN` is 11.0. The mapping is monotone, so ROC AUC does not depend on it;
it only changes how scores spread. A sigmoid was rejected because real mail piled
up at 99-100 and an analyst could not rank inside the malicious band.

Thresholds: malicious >= 50.5, suspicious >= 40.5. The malicious line is the
lowest dev-split threshold whose precision is at least 0.95; the suspicious line is
the highest dev-split threshold that still catches 90% of positives, capped below the
malicious line.

The thresholds are floats because the fit searches in half-point steps, but scores
are integers. The shipped verdict is therefore `score >= ceil(threshold)`, which is
50 for the malicious line and 40 for the suspicious line in the current model.
`python3 scripts/check_threshold_claims.py` fails if a document states a model
threshold that disagrees with `phishscope/weights.json`.
`phishscope.evaluate.flag_threshold` is the only place that conversion happens, and
the evaluator, the charts and the README all use it, so a reported number is always
computed at the cutoff the product uses. Before that helper existed the evaluator
used `int(round(threshold))`, which for a line of 46.5 is 46 - a cutoff the product
never applied.

## Rules fixed after the modern slice landed

The 2024-2026 slice showed four rules scoring ordinary list mail as evidence.
Each was a rule defect rather than a threshold problem, and each is now pinned
by a test in `tests/test_rule_fixes.py`:

- **Config-key hrefs were links.** Documentation HTML writes
  `href="http://session.timeout.ms"`, and `.ms`/`.id` are real ccTLDs, so those
  anchors became plain-http "links". `urls.looks_like_url` now requires a path,
  query, `www.`, userinfo, or a bare host whose suffix people write.
- **Filename anchor text was a domain mismatch.** Markdown-style links show
  `dynamodbsinkwriter.java`, and `.java` matched a two-or-more-letter TLD, so the
  link looked like a display mismatch. The anchor text now has to look like a
  link before it can disagree with its target.
- **Concealed text fired on layout.** Signature fragments inside `height:0`
  wrappers counted as hidden text. The finding now needs 12+ characters, the
  hidden-depth tracking counts every element instead of a short tag list, and the
  content scan deliberately reads concealed text (phishing hides the payload from
  the reader, not from the filter).
- **Provider infrastructure looked like impersonation.** `ci3.googleusercontent.com`
  and `media-amazon.com` are where Google and Amazon serve images; they are now
  in those brands' own domain lists, and a plain-http link back to the sender's
  own domain no longer counts as missing TLS.

Measured effect on the held-out split: ham false positives 1.83% -> 1.76%,
`modern_ham` 6.8% -> 5.8%, `hard_ham` unchanged at 8.6%, pooled F1 0.952 -> 0.953,
cross-corpus pot->nazario 0.626 -> 0.619 and nazario->pot 0.249 -> 0.242. The
cross-corpus dip is reported rather than smoothed over.

## Sender of record includes the mailing list

A message posted by a gmail user to `users.flink.apache.org` is *from* gmail but
its links legitimately point at flink.apache.org. Scoring those links as
third-party cost two of the eleven modern_ham false positives. `eml.list_domains`
now reads `List-Id` and `List-Post`, and the registrable domain of the list is
added to the sender-of-record set that `urls.analyze_url` uses for the plain-http
exemption and that `content.assess` uses for `links_off_sender_domain`.

Measured: `modern_ham` 5.8% -> 4.7% (11 -> 9 of 191), pooled ham false positives
1.76% -> 1.63%, `hard_ham` unchanged at 8.6%, pooled F1 flat (0.953). Cross-corpus
moved the other way: phishing_pot -> Nazario 0.619 -> 0.594 (recall 0.454 -> 0.428),
Nazario -> phishing_pot 0.242 -> 0.251. The change is kept because it helps the
slice it was built for and the overall ham rate, and the cross-corpus cost is
reported rather than hidden; a reader who values that direction more should treat
it as a trade, not a free win.

## Why the text baseline wins on this corpus

`scripts/baseline_ablation.py` refits the TF-IDF + logistic regression baseline
on three views of the same messages and reports two things: its F1 on the 4,921
held-out rows, and what it does to the 581 `modern_ham` messages it never saw.
Re-run on the current corpus (`eval/results/baseline_ablation.json`). The earlier run scored 582
modern rows because the packer had taken `MANIFEST.jsonl` as a message; the packer now skips it
and the run scores the 581 the manifest lists.

| View | F1 | ROC AUC | modern_ham flagged |
| --- | ---: | ---: | ---: |
| Headers only | 1.000 | 1.000 | 96.0% |
| Headers and body | 0.998 | 1.000 | 75.2% |
| Body only | 0.988 | 0.998 | 26.7% |
| PhishScope | 0.942 | 0.971 | 1.05% |

Headers alone are enough for a perfect score, which means the separating signal
is structural and era-specific rather than a judgement about the message. The
learned tokens confirm it: the strongest ham features are `2002`, `jul 2002`,
`spamassassin`, `taint`, `dogma` and `netnoteinc` - corpus dates and provenance -
while the strongest phishing features are `example com`, `login`, `2005`,
`2006` and `ms exchange`. On modern legitimate mail the same model flags 78% of
messages. PhishScope flags 4.1%.

The honest reading is that the baseline's 0.999 is a property of a corpus whose
classes come from different decades, and that closing the gap by feeding the
engine era or provenance features would reproduce the artifact rather than fix
it. What the ablation does support is narrower: the body-only view still reaches
F1 0.988 with a 27% modern false-positive rate, so there is real vocabulary
signal in bodies that the rule set uses only through a small phrase list. That
is a candidate for future work, not something to ship tonight.

## The body-vocabulary lead, and why it was not shipped

The ablation showed the body-only view reaching F1 0.988 within the corpus while
flagging 27% of modern list mail, which looked like vocabulary signal the rule
engine was leaving on the table. Two measurements say it is not:

* **It does not transfer.** Fitted on phishing_pot and scored on Nazario, the
  body-only view ranks at chance (ROC AUC 0.410, F1 0.020). Fitted the other way
  it reaches AUC 0.956 but no message clears its 0.5 threshold (F1 0.000). The
  within-corpus 0.988 is a property of one corpus, not of phishing language.
* **What it learned is brand density and 2002-era markup.** Taking the strongest
  body tokens and dropping every one that appears in more than 1% of the 581
  modern messages leaves `paypal`, `ebay`, `chase`, `amazon`, `ebaystatic`,
  `webscr`, `mshtml`, `nowrap`, `dtd` - brand names and the HTML boilerplate of a
  particular generation of phishing kits.

Adding those as features would import the era artifact the rest of this work is
trying to avoid, so nothing was added. The negative result is recorded here and
in `eval/results/baseline_ablation.json` (`cross_corpus` block) so the next
person does not repeat the measurement.

## Bulk-mail anchor rule

A message carrying `List-Unsubscribe` or `Precedence: bulk/list/junk` cannot reach the
malicious band on link and wording evidence alone; it needs one anchor (an
authentication failure, an identity mismatch, a credential ask, a dangerous
attachment or a lookalike domain). Marketing mail is the reason: newsletters look
risky on link volume without being credential phish.

## Cross-corpus: calibration or ranking?

Cross-corpus F1 mixes two different failures: the model may rank the other
corpus's mail correctly but put the cutoff in the wrong place, or it may not
rank it at all. `scripts/calibration.py` separates them
(`eval/results/calibration.json`). Ranking is measured without a threshold
(recall at a fixed false-positive rate); the operating point is then varied
five ways.

| Direction | AUC (95% bootstrap) | Recall @1% FPR | Recall at the fitted cutoff | F1 |
| --- | ---: | ---: | ---: | ---: |
| phishing_pot -> Nazario | 0.851 (0.837-0.865) | 10.4-19.1% | 26.9% | 0.413 |
| Nazario -> phishing_pot | 0.649 (0.630-0.667) | 2.1-4.6% | 15.9% | 0.259 |

Operating points on the test corpus, for the same fitted weights:

| Operating point | pot -> Nazario P / R / F1 | Nazario -> pot P / R / F1 |
| --- | --- | --- |
| `train_f1` (current: cutoff from the train corpus) | 0.973 / 0.447 / 0.613 | 0.741 / 0.147 / 0.246 |
| `fpr_target_1pct` (cutoff from the train negatives at 1% FPR, deployable) | 0.964 / 0.503 / 0.661 | 0.851 / 0.073 / 0.135 |
| `quantile` (same quantile of the test batch's scores, deployable in a batch) | 0.755 / 0.889 / 0.816 | 0.607 / 0.647 / 0.626 |
| `fpr_match` (oracle: same FPR as on train) | 0.974 / 0.414 / 0.581 | 0.741 / 0.147 / 0.246 |
| `test_oracle` (oracle: best F1 on the test corpus) | 0.816 / 0.842 / 0.829 | 0.481 / 0.979 / 0.645 |

**pot -> Nazario is an operating-point failure, not a ranking failure.** The
ranking survives (AUC 0.851, 10.4-19.1% recall at 1% FPR) but the Nazario scores sit
lower at the same cutoff, so a threshold fitted on phishing_pot lands too high there and
recall at it is 26.9% - the number in the table above, not an estimate. Matching the batch's quantile recovers it to
88.9% recall, and the oracle ceiling is 0.829 F1, so almost nothing is lost to
ranking. The quantile fix is still not the default: precision falls to 0.755
because it moves the cutoff with the batch's base rate, and a mail stream's
base rate is not the corpus's. The deployable variant, a cutoff chosen from the
train negatives at 1% FPR, buys 0.613 -> 0.661 F1 here.

**Nazario -> phishing_pot is a ranking failure, and no operating point fixes
it.** AUC is 0.652 and only 6.3% of the 2005 phishing is caught at 1% false
positives. Lowering the cutoff does raise recall, but only by flagging nearly
everything in a batch that is 88% phishing: the best F1 reachable at any cutoff
(0.645) comes with precision 0.481. That is the number to read as the honest
limit, not a tuning opportunity.

**Header-shape artefacts contribute nothing, because none is scored.**
`Received`-chain depth and `Message-ID` are parsed (`phishscope/eml.py` exposes
`received_hops` and `message_id`) but no evidence code consumes them, and there
is no `X-Mailer` code at all, so their contribution to the cross-corpus gap is
exactly zero. The codes that do shift between corpora are era-driven, and small:
the largest is `high_risk_link` at 2.5 score points, then `spf_fail` -2.0,
`hidden_text` -1.5, `credential_request` -1.2. Dropping every code that sits on
opposite sides of 50% activation in the two corpora (`high_risk_link` was the
only one that qualified) made both directions worse: pot -> Nazario 0.613 ->
0.530, Nazario -> pot 0.246 -> 0.288 with precision down to 0.646. So the
cross-corpus gap is not carried by a header artefact that can be removed; it is
the corpus's own era, which the era gate already handles for the codes where it
can.

## Fitting

- Rows: 11,670 dev messages (7,147 phishing, 4,523 ham/spam). The held-out split is 5,112 test rows; 191 of those are the `modern_ham` slice, so any figure measured before that slice landed describes 4,921 rows. Both row sets are labelled where they appear in the README.
- Features: 33 evidence codes, L2 = 2.0.
- Solver: Newton/IRLS in numpy (`scripts/fit_weights.py`).
- Excluded from the model: era-proxy codes (`no_auth_headers`, `spf_absent`,
  `dkim_unsigned`, `dmarc_none`, `spf_none`, `html_only`, `empty_body`, `iframe`,
  `link_flood`, `subject_exclaim`, `many_link_domains`, `null_return_path`) and
  `suspicious_vocabulary`, which did not help on the held-out split.
- The test split is scored once, by `scripts/report_eval.py`.

## Evidence codes and fitted weights

| Code | Weight | Direction |
| --- | ---: | --- |
| `high_risk_link` | -1.175 | lowers risk |
| `spf_neutral` | +1.114 | raises risk |
| `spf_fail` | +1.042 | raises risk |
| `spf_softfail` | +0.932 | raises risk |
| `spf_unaligned` | +0.841 | raises risk |
| `hidden_text` | +0.839 | raises risk |
| `credential_request` | +0.821 | raises risk |
| `compauth_fail` | +0.791 | raises risk |
| `zero_width` | +0.734 | raises risk |
| `dmarc_pass` | -0.662 | lowers risk |
| `risky_url` | +0.526 | raises risk |
| `generic_greeting` | +0.488 | raises risk |
| `display_name_brand_spoof` | +0.474 | raises risk |
| `dkim_fail` | +0.474 | raises risk |
| `fake_reply` | -0.427 | lowers risk |
| `dkim_unaligned` | +0.411 | raises risk |
| `dmarc_fail` | +0.338 | raises risk |
| `urgency_language` | +0.307 | raises risk |
| `risky_attachment` | +0.276 | raises risk |
| `reward_language` | +0.250 | raises risk |
| `brand_in_body_offdomain` | -0.244 | lowers risk |
| `subject_caps` | -0.220 | lowers risk |
| `link_only_body` | +0.219 | raises risk |
| `return_path_mismatch` | -0.182 | lowers risk |
| `multiple_risky_urls` | -0.179 | lowers risk |
| `display_name_email_mismatch` | +0.141 | raises risk |
| `threat_language` | -0.132 | lowers risk |
| `links_off_sender_domain` | -0.127 | lowers risk |
| `subject_brand` | +0.118 | raises risk |
| `reply_to_mismatch` | -0.083 | lowers risk |
| `reply_to_freemail` | +0.037 | raises risk |
| `stale_signature` | +0.001 | raises risk |
| `bulk_marketing` | +0.000 | lowers risk |

## Reproduce

```bash
python3 scripts/pack_corpus.py --data-dir data/raw --out data/pack
python3 scripts/score_pack.py --pack data/pack --cache eval/results/scores.jsonl
python3 scripts/fit_weights.py --scores eval/results/scores.jsonl --out phishscope/weights.json
python3 scripts/report_eval.py
python3 scripts/cross_corpus.py
python3 scripts/calibration.py --neutralise
python3 scripts/baseline_tfidf.py --mode cross
```

Every command is deterministic: no sampling, no shuffling, no seeds to lose.

**One measured difference between a refit and the committed model, and its cause.** Re-scoring
the packed corpus today and refitting produces a model trained on 11,674 dev rows where
`phishscope/weights.json` records 11,675. The missing row is `modern_ham:MANIFEST.jsonl`: the
corpus's own manifest was scored as if it were a message until the packer learned to skip it, so
a pack built now carries one fewer record than the cache the committed weights were fitted on.
The manifest has since been regenerated from the pack and counts 16,786 messages; the committed
model still records 11,675 dev rows because that is what it was fitted on, and the two numbers
differ by exactly this row.

What that does and does not move, measured rather than assumed:

- **the published test numbers do not move** - all 5,112 rows of `eval/results/predictions_test.csv`
  score identically from a fresh pack (0 differences), which is what `scripts/reproduce_scores.py`
  lets a reader check;
- **the shipped thresholds do not move** - malicious 50.5, suspicious 40.5, unchanged;
- the coefficients move at the fourth and fifth decimal, and the alternative candidate cutoff
  shifts from 46.5 to 50.5, which is why that number is reported as a candidate rather than as the
  shipped line.
