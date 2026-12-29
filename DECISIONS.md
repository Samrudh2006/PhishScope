# Decisions

Every choice in this repository that a reviewer might reasonably ask "why that
way?" about, written the way it was actually made: what was decided, what else
was on the table, why this one won, and what it cost. Decisions that were later
reversed keep both entries, because a log that only records wins is not a log.

Cite an entry as **PS-4**, for example in a review comment.

---

## PS-1 — The shipped cutoff is 47, because that is the model's own boundary

> **Superseded 29 December 2026.** The model was refitted; `phishscope/weights.json` now sets
> the malicious threshold to 49.5, so the shipped cutoff is 50 and the entry below describes
> the decision as it stood. The reasoning is unchanged - one function converts the model's
> float boundary into the integer the verdict uses - only the number moved.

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

---

## PS-18 — An empty message may be held, but it cannot be quarantined

**Decision.** Scoring applies an evidence ceiling: a message with no findings at
all stays below the suspicious band, and a message whose only finding is the
absence of a body may be held for review but cannot reach MALICIOUS (`401fded`).

**Alternatives.** Raise the threshold, which was the obvious fix.

**Why this one.** The defect was not the threshold. The fitted intercept is
-2.79 and the `empty_body` weight is 1.199, so an empty message reached a score
of 54 against a cutoff of 46.5 and was quarantined on one content finding, with
no authentication evidence, no links and no attachments. A header-only message
and a delivery bounce did the same. Raising the cutoff would have moved every
message, including the ones carrying real evidence.

**Cost.** Some messages that scored above the line now come back below it, and
the measured numbers moved when this shipped. `NO_EVIDENCE_CODES` is a list that
has to be maintained as evidence codes are added.

---

## PS-19 — A 100 KB link is truncated in the report, and the finding stays

**Decision.** The report truncates what it quotes from a URL; the finding and
its score are unchanged (`401fded`).

**Alternatives.** Print the URL in full, which is what happened: a one-line
message produced a 100,912-byte text report. Or drop the finding.

**Why this one.** The report is read by a person and pasted into a ticket. A
single long URL can push everything else off the screen and make the ticket
unusable. Truncating the quote keeps the evidence readable; dropping the finding
would remove the reason for the verdict.

**Cost.** The analyst sometimes has to open the message to see the full URL,
which is one extra step on exactly the messages that are most suspicious.

---

## PS-20 — Every evidence code needs two fixtures: one that fires it, one that must not

**Decision.** `tests/test_signals.py` holds a real phishing fixture that must
fire each evidence code and a real ham fixture that must not.

**Alternatives.** One fixture per code, which proves it fires; or a coverage
target on the scoring module.

**Why this one.** A code that fires on everything passes a "does it fire" test
and destroys precision. The ham half is the half that catches the rule being too
broad, and every one of the rule fixes in PS-10 through PS-14 started as a ham
fixture that fired when it should not have.

**Cost.** Two fixtures per code, roughly 40 codes, and each fixture is a real
message that has to be small enough to commit and rich enough to exercise the
code.

---

## PS-21 — The console analyses the message in the tab, and never uploads it

**Decision.** `docs/engine/` carries a copy of the Python package, Pyodide loads
it in the browser, and the same `analyze_bytes()` entry point runs there.

**Alternatives.** A server endpoint that accepts a posted `.eml`.

**Why this one.** The message a user brings to a phishing triage tool is the
evidence of an attack against them: it contains their address, their
correspondents and often a live credential-harvesting link. Uploading it to a
demo server is the wrong default for a security tool, and a static page also
means no server to keep alive.

**Cost.** The engine copy has to be rebuilt when the package changes, the page
is slow to start, and there is no server-side telemetry to learn from.

---

## PS-22 — Per-source recall is published, not just the pooled number

**Decision.** Recall is reported per source (phishing_pot 0.972, Nazario #0
0.868, #1 0.887, #2 0.856, #3 0.958, 2005 0.500) and the ham rate per slice
(`easy_ham` 0.8%, `easy_ham_2` 0.43%, `modern_ham` 2.1%, `hard_ham` 8.6%).

**Alternatives.** One pooled figure, which is the number a reader asks for and
the only one a summary needs.

**Why this one.** The pooled 0.944 hides a 0.500 on the 2005 Nazario set, which
is the most useful single fact about this model: it is tuned for modern mail and
degrades on older plain-text phishing. A pooled number would have made that
invisible.

**Cost.** A table that invites the reader to ask why one slice is at 0.500, and
an answer that is a limitation rather than a fix.

---

## PS-23 — Spam is measured and published although it is out of scope

**Decision.** The README reports that 18.8% of the corpus's spam is caught at
the phishing cutoff, and says explicitly that this is not the target.

**Alternatives.** Omit the column, since PhishScope is not a spam filter.

**Why this one.** The corpus contains 1,846 spam messages and a reader will
notice them in the counts. Reporting the rate with "low by design" attached is
more credible than leaving a gap someone else will fill with a guess.

**Cost.** A number that looks like a weakness in a table of strengths, and an
explanation that has to travel with it.

---

## PS-24 — The hard-ham slice is kept, named as the weakest, and not tuned away

**Decision.** `hard_ham` (6 of 70 flagged, 8.6%) stays in the corpus and in the
results table, and the README says the fix is deferred.

**Alternatives.** Drop the slice, which would raise the pooled false-positive
rate's appearance; or tune until it moves.

**Why this one.** Those messages are pre-TLS newsletters whose only risk
evidence is link volume and plain `http://`, and the engine has no signal that
says "bulk marketing". Every attempt to separate them so far traded phishing
recall for it, and a tuned threshold would have moved the whole distribution to
fix 70 messages.

**Cost.** The weakest slice is visible in the headline table, and the roadmap
carries the real fix (an era-aware link score plus a newsletter classifier) as
unfinished work rather than as a solved problem.

---

## PS-25 - Streaming history is stated policy, and it is bounded

**Decision.** `phishscope stream` adjusts the batch score by at most +-12: +6 for
a From domain never seen in this stream, +2 for a new sender address, -8 for a
domain with five or more earlier messages and none flagged. Suppression by an
analyst mark is applied after scoring, caps the verdict at benign, keeps the
score the message itself earned and names the mark in the action line.

**Alternatives.** Fit the adjustments on the corpus like the evidence weights;
leave history out of the score entirely and show it as context only; let an
analyst mark drop the message silently.

**Why this one.** A fitted adjustment would be fitted on the same corpus that
already decides the weights, and the measurement that matters for a queue - what
history does to precision and recall as it fills up - cannot be made on the
batch corpus at all. So the numbers are set from the structure of the problem
(novelty can never outweigh the weakest authentication signal, relief only after
five clean messages) and then measured, once, in `scripts/measure_stream.py`.
That measurement is published whether or not it flatters the feature: it bought
recall and cost precision on the 300-message gate pack. Silent suppression is
what makes an analyst distrust a queue, so a suppressed message says so.

**Cost.** The bonus over-fires on a stream where most senders are new, which the
gate-pack measurement shows. The bound of +-12 is a ceiling on what the feature
can ever contribute, so a message whose only problem is a novel sender can never
be called malicious on that basis.

---

## PS-26 - A URL feed gets bands, because a URL has no headers

**Decision.** `phishscope stream --url-feed` scores each URL with the URL rules
alone and reports a band: malicious from 20 points, suspicious from 8.

**Alternatives.** Reuse the message threshold of 47, which no single URL flag can
reach; or report the raw points with no band at all.

**Why this one.** A URL's points are not a message score: there is no SPF, no
DKIM, no DMARC and no content behind them, so the fitted boundary does not mean
what it means on a message. Twenty points is above every single weak flag
(shortener 5, plain http 3, redirect 6) and inside the range of the flags that
are findings on their own (IP literal 12, userinfo 12, brand lookalike), so one
weak signal cannot band a URL as malicious by itself. The boundaries are policy
and are labelled as such in the code, not fitted.

**Cost.** The URL feed's bands are not comparable with the message verdicts, and
the JSON says `points` next to `band` so nobody has to guess which scale they
are reading.

---

## PS-27 - An export is validated against the finding that produced it

**Decision.** `phishscope export` runs its own validator before writing
anything, and refuses to emit a Sigma rule or STIX bundle that fails. The Sigma
validator compares the rule's evidence list with the analysis's findings in both
directions and checks the level against the verdict; the STIX validator checks
required properties, id and pattern shape, and that every `object_refs` and
`created_by_ref` resolves inside the bundle.

**Alternatives.** Emit and let the consumer validate; ship a JSON schema and
skip runtime checks.

**Why this one.** The failure that matters is not malformed YAML - a consumer
rejects that loudly. It is an export that is perfectly valid and says something
the analysis did not: a rule keyed on codes the finding never had, a report
pointing at an indicator that was dropped, an id that changes every run so the
same mail creates a new rule each time. Those pass every generic validator and
fail at the only moment they matter, which is when an analyst trusts them. Ids
are derived from the message, so an export is reproducible and de-duplicable.

**Cost.** The validators encode this project's own expectations, so they are not
a STIX conformance suite. The bundle is checked for the properties a consumer
needs, not every optional property in the specification.

---

## PS-28 - Enrichment records its sources, including the ones that did not answer

**Decision.** `phishscope enrich` writes, for every domain, a `sources` block with
the URL it asked, the time it asked, and either the parsed answer or
`unavailable: <error type>`. A source that fails is recorded once and not
retried; `--offline` serves the cache and marks what is missing.

**Alternatives.** Drop a failed lookup silently and show only what arrived;
retry with a longer timeout until something answers; put a paid feed behind the
gap.

**Why this one.** The reader's next question is always "how old is this?" and a
field that is simply absent cannot be told apart from a field that is genuinely
empty - "no certificate ever issued" and "we could not ask" look identical. The
committed example shows both at once: RDAP and DNS answered, crt.sh did not, and
the file says so. Retrying into a timeout turns a slow third party into a slow
queue.

**Cost.** A stale cache entry up to 24 hours old can be shown as current unless
the reader checks `fetched_at`; the TTL is a policy, not a guarantee, and the
timestamp is in the file so it can be checked.

---

## PS-29 - The second detection family is published with the result that it adds nothing

**Decision.** `phishscope/dom.py` implements template similarity as a separate,
measurable family, and the README publishes what it did on the gate pack: 0.950
precision at 0.253 recall on its own, and no phishing message caught that the
engine missed, at the cost of one extra false positive.

**Alternatives.** Leave the family out because it does not help yet; ship it
with only its own precision/recall and let the reader assume it adds coverage;
build the bank from all phishing messages, which would have made the number look
good and meant nothing.

**Why this one.** The claim the user asked about is "a second family, measured".
A family that is measured and honestly reported as adding nothing today is worth
more than one reported at a flattering number measured against its own bank. The
threshold is fixed in advance for the same reason: a cut chosen on the
evaluation set measures the choice, not the family.

**Cost.** A reader can reasonably conclude the feature should not be switched on
for this corpus, and they would be right - it is off by default in the engine
and reachable only through the module and the measurement script until a bank
built from a live queue's confirmed messages shows it earns its place.

---

## PS-30 - The nightly gate protects a subset, and says which one

**Decision.** The nightly job scores the committed 300-message gate pack, not the
5,116-message held-out split, and fails on any drop in precision or recall
against a baseline file that records the engine fingerprint. The workflow file,
the baseline's `note`, and the README all state the subset.

**Alternatives.** Download the full corpus nightly and score it; run only the
unit tests nightly; let a drop notify rather than fail.

**Why this one.** A nightly job that depends on 200 MB from three external
servers fails for reasons that have nothing to do with the engine, and a job
that fails for the wrong reason gets muted. The gate pack is in the repository,
scores in seconds, and catches the drift this job exists for: a dependency that
changes HTML parsing, a hand-edited weights file, a rule that starts firing on
ham. Failing rather than notifying is the difference between a gate and a diary.

**Cost.** The headline numbers are not protected by this job, and the README says
so rather than letting a green badge imply more than it proves.

---

## PS-31 - The authoring view hands over a file, never a commit

**Decision.** The console validates a detector, runs it against a finding in the
tab, and downloads the JSON plus the `git add` / `git commit` lines. It holds no
token, calls no API, and has no button that writes to the repository. The file it
writes is read by `phishscope/detectors.py`, which applies the same validation.

**Alternatives.** A commit button with a pasted personal access token, which is
the obvious way to make "save" feel finished; or keeping detectors inside the
console's local storage only.

**Why this one.** A static page on a public URL that asks for a token is a page
whose whole job becomes stealing one, and a rule that lives only in one browser's
local storage is not a rule the team shares or CI runs. Handing over a file keeps
the credential out of the page and puts the rule in the repository where it is
reviewed, versioned and run.

**Cost.** One extra step for the analyst - download, then commit. And the
detector is a routing rule over evidence codes, not a way to invent new evidence:
the console cannot teach the engine a new signal, only route the ones it has.

---

## PS-32 - A domain mark is withheld when the message carries its own evidence

**Decision.** An analyst's per-domain benign mark is applied last, and it is
withheld when the message fails an authentication check (or asks for credentials,
or links to a lookalike host) and scores in the malicious band. A withheld
suppression is visible: `suppressed` stays false, `suppression_withheld` is true,
the verdict is suspicious and the action line names the mark.

**Alternatives.** Let the mark suppress everything from the domain, which is what
"mark this domain benign" plainly says; or refuse domain marks entirely and
require per-message triage.

**Why this one.** Measured on 10,605 real messages in arrival order: an analyst
marking a domain benign after one ham message suppressed 2,577 later messages,
524 of them phishing. That is not a hypothetical - a domain can send ordinary
mail and be compromised the next week, or run both a newsletter and a credential
phish. The mark is a statement about the domain's usual traffic, so it cannot
answer for a message whose own headers fail authentication.

**Cost.** The analyst still sees alerts from a domain they marked, which is the
annoyance the feature existed to remove; and a withheld alert lands in the
suspicious band rather than the malicious one, so it is visible in the queue but
does not count as a detection at the malicious threshold. The counts for both are
in `eval/results/stream_corpus.json`.

---

## PS-33 - A campaign key has to name something that was copied

**Decision.** Campaign grouping derives its keys from evidence the analyser
already produced - the HTML kit fingerprint, an attachment hash, a URL path
template, and a subject stem - and only the first three group on their own. A
subject match counts only inside one sender's registrable domain. Every key has
to carry real content: a fingerprint with no visible text is not a kit, an
attachment hash of zero bytes is not a file, and a path is a page only when it
has two segments, ten letters and no tracker word in it.

**Alternatives.** Group on the corpus split's key (registrable From domain plus
the first six words of the subject), which already exists and is cheaper; or
group on the DOM fingerprint alone and let one wave's page carry the campaign.

**Why this one.** The split key is deliberately coarse so campaign variants
cannot straddle dev and test - it groups *more* than a wave, which is right for
splitting and wrong for a queue. The DOM key alone missed the waves that rotate
their page but keep the attachment. And the naive version of every key failed
measurably rather than hypothetically: the text-less skeleton merged a 2002
newsletter with five 2026 phishing kits, the empty-file hash merged 35
phishing_pot messages, and a subject-only key merged unrelated waves that share
a generic subject line. After the fixes, no campaign in the 300-message gate pack
holds both a phishing and a ham message.

**Cost.** The grouping is only as good as the evidence the engine extracts, so a
message with no HTML body, no attachment and a generic subject lands in a
campaign of one - on phishing_pot that is 4,714 of 6,000 messages. Grouping
legitimate mailing-list mail produces "campaigns" of list threads: 33 of 150 ham
messages in the gate pack, which is why the number is published next to the
phishing ones instead of being left out.

---

## PS-34 - A code that argues for innocence may not argue for guilt

**Decision.** `scripts/fit_weights.py` pins the fitted weight of every evidence code
whose static points are negative to zero or above. Those codes are the ones that say
a message looks fine - `dmarc_pass` is -14 points - and a contribution is
`weight * points`, so a negative weight on one of them turns two negatives into a
positive: the fitted weight of -0.75 on `dmarc_pass` added +10.5 toward malicious.
The pinned codes keep their evidence; they can only subtract from the score.

**Alternatives.** Leave the fit unconstrained, which is what ships, and treat the
inversion as a corpus artefact to explain in prose. Or pin every weight to be
non-negative, which fixes the same inversion but was measured first and cost 22
points of recall on dev (0.965 to 0.740), because the fit had been using several
positive-points codes as ham indicators and taking that away collapsed the model.

**Why this one.** A tool for an analyst cannot tell them that a message passing SPF,
DKIM and DMARC is more suspicious for it. The narrower rule fixes that at a
measured price rather than at any price.

**Shipped as an exclusion, not a clamp.** `scripts/measure_auth_interaction.py`
then showed why the clamp is the wrong shape: 1,358 of the 5,995 phishing_pot
messages carry a DMARC pass, modern_ham carries 1 of 582, and Nazario, easy_ham,
hard_ham and spam carry none - 1,359 of 1,359 passes come from the modern phishing
corpus, because the mbox archives drop the Authentication-Results header. A
coefficient on that code learns which corpus a message came from. So
`fit_weights.py` now excludes `dmarc_pass` from the fitted weights by default: the
finding is still shown to the analyst with its points, and it does not enter the
fitted score. The sign lock stays as the general invariant for any future
negative-points code.

Clamping every weight non-negative instead was measured and rejected: dev recall
0.965 -> 0.763, F1 0.958 -> 0.847, because the fit had been using several
positive-points codes as ham indicators. The narrow exclusion keeps recall at
0.935 on dev.

**Cost, measured on the committed 300-message gate pack** (`eval/results/auth_sign_fix.json`,
`python3 scripts/measure_auth_sign_fix.py`), both sides on the same messages:

| | before | after |
| --- | ---: | ---: |
| cutoff | 47 | 50 |
| precision | 0.9931 | 0.9926 |
| recall | 0.960 | 0.893 |
| malicious / suspicious / benign | 145 / 30 / 125 | 135 / 38 / 127 |

19 messages carried an inverted `dmarc_pass` contribution, 199.5 points in total; 5
of those 19 change verdict, and 10 messages change verdict in all.

**Shipped, with the corpus re-scored.** The held-out split moves from precision
0.961, recall 0.944, F1 0.952, ROC AUC 0.985, 1.22% ham false positives and
cross-corpus phishing_pot -> Nazario F1 0.613 to precision 0.959, recall 0.916,
F1 0.937, ROC AUC 0.975, 1.22% ham false positives and cross-corpus F1 0.386. The
recall is the price and it is stated on the page rather than buried: 2.8 points of
recall for a tool that no longer argues that authenticated mail is suspicious. The
cutoff moved with the refit, from 47 to 51, which is why `hard_ham` reads 10.0%
rather than 8.6%.
