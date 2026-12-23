# Decisions

Every choice in this repository that a reviewer might reasonably ask "why that
way?" about, written the way it was actually made: what was decided, what else
was on the table, why this one won, and what it cost. Decisions that were later
reversed keep both entries, because a log that only records wins is not a log.

Cite an entry as **PS-4**, for example in a review comment.

---

## PS-1 — The shipped cutoff is 47, because that is the model's own boundary

**Decision.** `phishscope/weights.json` sets the malicious threshold to 46.5;
scores are integers; `flag_threshold` takes the ceiling, so a message flags from
47 upward. That one function is the only place the conversion happens, and the
evaluator, the charts and the console all call it.

**Alternatives.** Pick a round number (50 or 45) by taste, which is what most
tools do; or expose the float threshold and let each surface round it.

**Why this one.** A cutoff chosen by taste is a second model nobody documented.
Deriving it from the fitted boundary means the shipped verdict and the measured
verdict cannot disagree. The measured cost of moving it is published: 45 gives
0.941 precision / 0.966 recall, 47 gives 0.961 / 0.944, 50 gives 0.972 / 0.927.

**Cost.** The headline number is at an awkward 47, and moving it by one costs
recall faster than it buys precision, so the README has to explain why 47 to 50
(+1.1 points of precision for -1.7 of recall) is the wrong trade for a triage
queue.

---

## PS-2 — Reversal: the charts used to say the cutoff was 52

**Decision.** The two charts that labelled the shipped cutoff 52 now read it
from the model, and a test (`tests/test_shipped_threshold.py`) fails if 52
reappears.

**What changed my mind.** 52 was typed into the chart script. No committed
measurement supports it and the product never applied it. It survived because a
number in a picture looks like a measurement.

**Cost.** Regenerating the charts, and admitting in the README that the earlier
pictures were wrong. The general lesson is the next entry.

---

## PS-3 — Anything printed twice is generated from the one place that computes it

**Decision.** The facts page, `llms.txt`, the console's JSON-LD, the charts and
the README's figures all read `eval/results/*.json`; `scripts/build_facts.py`
regenerates the surfaces, and `tests/test_answer_surfaces.py` fails when a
committed surface is stale or when the console JSON-LD drifts from the metrics
file.

**Alternatives.** Hand-maintained pages with careful review, which is what every
project starts with.

**Why this one.** PS-2 is what hand-maintenance costs: one typed literal, two
wrong pictures, and a number that never existed. A generated surface can still
be wrong, but only in the place that computes it, which is the place the tests
already cover.

**Cost.** Every measurement change now requires a regeneration step, and a
surface that is not regenerated fails the build rather than being quietly stale.

---

## PS-4 — The negatives stay 2002-2005 mail, and the gap is published

**Decision.** The corpus keeps the SpamAssassin 2002-2005 ham and adds 581
2024-2026 Apache list messages (`modern_ham`). It does not substitute a modern
corpus, because none exists that can be licensed and downloaded.

**Alternatives.** Quietly top up the negatives with modern mail from a scraped
source; or drop the old ham to make the corpus look current.

**Why this one.** The old ham is the only large, licence-clear, labelled set
available, and removing it would leave the tool with no measured false-positive
rate at all. The honest response is to say what the negatives are and what the
gap costs.

**Cost.** The corpus is era-confounded, which is exactly why a bag-of-words
model scores 0.999 F1 on it (PS-8) and why cross-corpus transfer collapses
(PS-7). Every headline number carries that caveat, and the roadmap names the
missing modern consumer-mail corpus as the biggest gap.

---

## PS-5 — Era-aware `http://` scoring, the largest single gain

**Decision.** Plain `http://` is not treated as risk in mail dated before 2016.

**Alternatives.** Score plain http as risk everywhere, which is correct for
modern mail and wrong for the corpus.

**Why this one.** It was measured on the dev split and confirmed once on test:
F1 0.913 to 0.932, cross-corpus phishing_pot to Nazario F1 0.437 to 0.626 with
AUC 0.719 to 0.927, `hard_ham` false positives 47.1% to 42.9%. No other single
change came close.

**Cost.** A date rule inside a detector, which is the kind of thing that rots:
if the tool is ever pointed at mail with forged dates, the era logic can be
turned against it. That risk is accepted and written down rather than hidden.

---

## PS-6 — The global anchor rule was rejected; the bulk-mail-only version shipped

**Decision.** A malicious verdict needs an identity, authentication, credential
or attachment anchor *only for bulk mail* (`List-Unsubscribe` / `Precedence`).

**Alternatives.** Require an anchor for every message, which raises precision to
0.975.

**Why this one.** Applied globally, recall fell from 0.90 to 0.62. A triage tool
that misses 38% of phishing to look precise is solving the wrong problem.

**Cost.** Precision on non-bulk mail is lower than it could be. The narrow rule
buys ham false positives 3.7% to 3.2% and `hard_ham` 56% to 47% without touching
recall.

---

## PS-7 — Cross-corpus is published, and calibration is separated from ranking

**Decision.** Both transfer directions are published (0.613 and 0.246 F1), and
`scripts/calibration.py` measures whether each failure is an operating-point
problem or a ranking problem.

**Alternatives.** Publish the pooled number only, which is the flattering one;
or report the cross-corpus failure without diagnosing it.

**Why this one.** The two directions fail differently, and the difference
decides what to do next. phishing_pot to Nazario is calibration: AUC 0.927, 48.4%
recall at 1% false positives, scores sitting 8 points lower at the median. Nazario
to phishing_pot is ranking: AUC 0.652, and the best F1 any cutoff reaches (0.645)
needs precision 0.481, which means flagging nearly everything.

**Cost.** The diagnosis is more work than the number, and it produces a fix that
is deliberately not shipped: matching the batch's quantile recovers pot to
Nazario to 0.816 F1, but precision falls to 0.755 because it moves the cutoff
with the batch's base rate, and a mail stream's base rate is not the corpus's.
The deployable variant (a cutoff from the train negatives at 1% FPR) buys
0.613 to 0.661.

---

## PS-8 — The text baseline that beats PhishScope is published, with the reason

**Decision.** A TF-IDF plus logistic-regression baseline is measured on the same
rows (F1 0.999 pooled against PhishScope's 0.952) and published with an ablation
that explains the gap.

**Alternatives.** Leave the baseline out, or report it without the ablation.

**Why this one.** A reviewer will run a baseline anyway. The ablation
(`eval/results/baseline_ablation.json`) shows where the score comes from: the
headers-only view reaches 1.000 F1 and flags 98.3% of 581 unseen modern list
messages, and its strongest tokens are `2002`, `spamassassin` and `mshtml`. It
learned which decade a message came from.

**Cost.** The README now contains a table where a simpler model wins. The
argument for PhishScope is not the F1: it is that every point of the score is
attached to named evidence, and that it flags 4.1% of modern mail where the
baseline flags 78%.

---

## PS-9 — Two row counts are reported because two experiments used different rows

**Decision.** 5,116 is the held-out split; 4,925 is the same split without the
191 `modern_ham` rows, which is what the baseline was fitted and scored on. Both
are stated, and the comparison table quotes PhishScope on 4,925 so both columns
describe the same messages.

**Alternatives.** Quote 5,116 everywhere and let the comparison mix row sets.

**Why this one.** Mixing row sets across a comparison table is the quietest way
to make a tool look better or worse than it is, and nobody would catch it.

**Cost.** A paragraph of explanation about why two numbers exist, and a reader
who has to keep them apart.

---

## PS-10 — The free-hosting suffix bug, and what fixing it bought

**Decision.** Free-host matching compares by host suffix, brand-in-path is not
suppressed by a brand token in the host, and credential wording in a subdomain
label counts.

**Alternatives.** The original equality check, which looked correct.

**Why this one.** Platform tenants (`*.vercel.app`, `*.workers.dev`,
`*.github.io`) never matched the free-hosting list, so 222 of 300 live
OpenPhish URLs scored as if they were on a normal domain. After the fix, external
recall went from 6.3% to 54.3% at an unchanged 1.0% benign flag rate, precision
0.864 to 0.982.

**Cost.** Ham messages carrying a high-risk link rose from 3.12% to 3.33%, and
cross-corpus moved in both directions (pot to nazario 0.594 to 0.613, nazario to
pot 0.251 to 0.246). Both are reported.

---

## PS-11 — The external URL check is never averaged with the message numbers

**Decision.** `docs/EXTERNAL.md` reports a URL-level result on 300 OpenPhish and
300 Tranco URLs, and says explicitly that it tests one component and makes no
message-level claim.

**Alternatives.** Fold the external result into the headline, which would read as
a stronger and more general validation than it is.

**Why this one.** A URL feed cannot test SPF/DKIM/DMARC alignment, reply-to
mismatches, credential language or attachments, which is most of the engine's
evidence. Averaging the two would produce a number that describes nothing.

**Cost.** Two results that a reader has to hold separately, and a message-level
external check that remains undone because no freely available raw `.eml` corpus
with real headers exists.

---

## PS-12 — Modern list mail was added as negatives, and it did not fix the slice it targeted

**Decision.** 581 2024-2026 Apache list messages are in the corpus as
`modern_ham`.

**Alternatives.** Leave the corpus at 2002-2005 and publish the era caveat only.

**Why this one.** Pooled F1 went 0.930 to 0.952, ham false positives 3.66% to
1.83%, and `hard_ham` 42.9% to 8.6%: it cut the worst slice by four fifths.

**Cost.** `modern_ham` itself did not improve (6.3% to 6.8%), because the model
was already flagging it for reasons the added rows do not explain. The README
reports that honestly instead of quoting only the `hard_ham` gain.

---

## PS-13 — List-Id-aware sender of record

**Decision.** For a mailing list, the list's own domain counts as the sender for
link scoring.

**Alternatives.** Always use the `From` domain, which misreads every list that
rewrites its senders.

**Why this one.** `modern_ham` false positives 5.8% to 4.7% and pooled ham 1.76%
to 1.63%.

**Cost.** Cross-corpus pot to nazario fell 0.619 to 0.594. A rule that helps the
slice this tool is deployed against costs a little on a transfer it already
fails. Both numbers are published.

---

## PS-14 — Absent authentication counts as evidence only from 2016 on

**Decision.** Missing SPF/DKIM/DMARC headers are evidence only in mail dated
2016 or later.

**Alternatives.** Treat absent authentication as suspicious everywhere, which is
correct for modern mail and an artefact on 2002-2005 mail.

**Why this one.** It is a correctness fix, not a tuning win: `modern_ham` 4.7% to
2.1%, pooled ham 1.63% to 1.36%, recall 0.946 to 0.944.

**Cost.** Recall gave up 0.2 points for a rule that exists only because the
corpus spans two decades. In a corpus of modern mail alone it would be
unnecessary, and the README says so.

---

## PS-15 — A verdict without evidence is not shipped

**Decision.** A message can only reach a malicious verdict if at least one named
evidence code fired (`401fded`).

**Alternatives.** Let the score decide alone, which is simpler and produces
slightly more detections.

**Why this one.** The product's claim is that every point of the score is
attached to something an analyst can disagree with. A high score with no
evidence would break that claim on exactly the cases where it matters.

**Cost.** Some messages that scored above the line now come back below it, and
the measured numbers moved when this shipped.

---

## PS-16 — SpamAssassin and rspamd are absent rather than invented

**Decision.** No numbers for either tool appear anywhere, because neither could
be installed in the build environment; `tools/compare_external.py` runs them on
a machine that has them and emits the same table.

**Alternatives.** Estimate their performance from published figures; or quietly
omit the comparison.

**Why this one.** A comparison row that nobody can reproduce is worse than an
empty row, and this project's whole argument is that its numbers can be checked.

**Cost.** The comparison looks less complete than a competitor's. The README says
which rows are missing and why, which is the next best thing to having them.

---

## PS-17 — CI pins a floor on precision, recall and the ham false-positive rate

**Decision.** `tests/gate.json` fixes threshold 47, precision 0.986, recall 0.96
and a ham false-positive rate of 0.0133 over 300 rows; the build fails below
them.

**Alternatives.** Pin the exact published numbers, or gate only on the unit
tests.

**Why this one.** The signal tests prove each evidence code fires; the gate
proves the shipped model still performs. Without it, a rule fix could quietly
trade recall for precision and nothing would say so.

**Cost.** The gate runs on a 300-row pack, so it catches regressions larger than
the sampling noise of that pack and nothing smaller.
