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

## Bulk-mail anchor rule

A message carrying `List-Unsubscribe` or `Precedence: bulk/list/junk` cannot reach the
malicious band on link and wording evidence alone; it needs one anchor (an
authentication failure, an identity mismatch, a credential ask, a dangerous
attachment or a lookalike domain). Marketing mail is the reason: newsletters look
risky on link volume without being credential phish.

## Fitting

- Rows: 11,280 dev messages (7,147 phishing, 4,133 ham/spam).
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
| `spf_neutral` | +1.385 | raises risk |
| `spf_fail` | +1.081 | raises risk |
| `spf_softfail` | +1.006 | raises risk |
| `spf_unaligned` | +0.911 | raises risk |
| `hidden_text` | +0.890 | raises risk |
| `credential_request` | +0.834 | raises risk |
| `compauth_fail` | +0.815 | raises risk |
| `zero_width` | +0.805 | raises risk |
| `dmarc_pass` | -0.695 | lowers risk |
| `generic_greeting` | +0.547 | raises risk |
| `fake_reply` | -0.479 | lowers risk |
| `display_name_brand_spoof` | +0.465 | raises risk |
| `dkim_fail` | +0.456 | raises risk |
| `dkim_unaligned` | +0.445 | raises risk |
| `high_risk_link` | -0.389 | lowers risk |
| `dmarc_fail` | +0.353 | raises risk |
| `urgency_language` | +0.330 | raises risk |
| `risky_attachment` | +0.299 | raises risk |
| `link_only_body` | +0.295 | raises risk |
| `risky_url` | +0.290 | raises risk |
| `reward_language` | +0.243 | raises risk |
| `brand_in_body_offdomain` | -0.202 | lowers risk |
| `return_path_mismatch` | -0.183 | lowers risk |
| `subject_brand` | +0.172 | raises risk |
| `links_off_sender_domain` | -0.171 | lowers risk |
| `subject_caps` | -0.145 | lowers risk |
| `display_name_email_mismatch` | +0.133 | raises risk |
| `multiple_risky_urls` | -0.090 | lowers risk |
| `reply_to_mismatch` | -0.066 | lowers risk |
| `threat_language` | -0.064 | lowers risk |
| `reply_to_freemail` | +0.060 | raises risk |
| `stale_signature` | +0.002 | raises risk |
| `bulk_marketing` | +0.000 | lowers risk |

## Reproduce

```bash
python3 scripts/pack_corpus.py --data-dir data/raw --out data/pack
python3 scripts/score_pack.py --pack data/pack --cache eval/results/scores.jsonl
python3 scripts/fit_weights.py --scores eval/results/scores.jsonl --out phishscope/weights.json
python3 scripts/report_eval.py
python3 scripts/cross_corpus.py
python3 scripts/baseline_tfidf.py --mode cross
```

Every command is deterministic: no sampling, no shuffling, no seeds to lose.
