## The build stamp names the page's commit, not the tip (31 December 2026)

`docs/build.json` is published as `/build.json` so a checker can tell which build it fetched:
it carries the commit the pages came from, the sha256 of each page, and a sentence saying what
the commit means. That commit is the **last one that changed a page**, not the commit at the tip
of the branch, and the difference is deliberate - the hashes beside it are that commit's bytes, so
the stamp answers a question a reader can check without a deploy log.

The consequence for the flow: a push that does not change a page leaves the stamp where it is,
and that is correct. A push that changes a page goes in two commits - the page, then
`python3 scripts/stamp_build.py` - and the stamp names the page commit. Changing the stamp to the
tip would make it stale on the next commit and read as a deploy that never happened, which is
exactly the fault it was fixed for.

# Development log

The dated record of what was built and measured. The README keeps the current state of the tool; this file keeps the history.

## Measuring the landing page (29 December 2026)

The page's faults this month were not visible in the CSS: a hero column that ended 146px above its
neighbour, an install card painting 85px of empty box, and a desktop capture rendered at 0.22
scale on a phone so its console text arrived at about 3px. Each passed every check we had.

    python3 scripts/measure_landing_layout.py            # 1440 and 390, local build
    python3 scripts/measure_landing_layout.py --width 390

It waits for every image to report complete with a non-zero naturalWidth before measuring, so a
lazy attribute added later cannot make it pass on a page that has not loaded. It reports blank
bands over 120px (painted elements only), column imbalance and painted trailing emptiness within
each row of a grid, image scale below 0.6 for raster captures, and anything wider than the
viewport. Run it before a deploy; it needs google-chrome and is deliberately not a check_ guard,
because a repository without a browser should not fail its build over it.

A raster capture of text - a console, a terminal, a code block - needs a phone-sized capture, not
a downscale. docs/img/console-live-390.png was taken by loading the console at 390 and running
?run=1; <picture> serves it below 640px. Vector charts are exempt: nothing is resampled, so their
scale factor says nothing about legibility.

## Filing a verdict in a case queue (26 December 2026)

A verdict is only evidence once an analyst's queue has it. `scan --post <url>` sends the
analysis the command just produced to a case queue, with the engine's own alert id (a hash
of the message bytes, so re-scanning the same mail is the same alert and the queue keeps one
case for it) and the 40-hex commit that produced the report. It is off unless you pass it.

```console
$ export PHISHSCOPE_INGEST_TOKEN=...   # the workspace token, never on the command line
$ phishscope scan report.eml --post https://your-queue/api/ingest
posted to the queue: case 0b0d...
```

The token is read from the environment variable `--post-token-env` names, so it does not
land in a shell history or a process list, and nothing prints it. A post the queue refuses
prints the queue's own reason and exits 3; a queue that cannot be reached exits 4. The
report is printed before the post either way, so a refusal costs no work - but it does
change the exit code, because a verdict that never reached the queue has to be visible in
whatever ran the engine.


## `explain`: the verdict, in a paragraph (24 December 2026)

```text
$ phishscope explain message.eml
Verdict malicious, score 100: update your KYC on your profile from postmaster@mg.demo-salon.ru
The engine's action: Quarantine and report to the security team.
What raised the score (8 signal(s), strongest first):
  - risky_url (url, 9 point(s), +4.20 to the score): riskiest link contentdelivery.mashreqbank.com:
    path references 'facebook' on a non-facebook domain
  - spf_none (auth, 2 point(s), +3.99 to the score): no SPF record result for the envelope sender
  ...
What argued the other way (2 signal(s)):
  - return_path_mismatch (auth): Return-Path domain red-collar.ru differs from From domain
    demo-salon.ru, -0.78 to the score
The signals above sum to 15.29 raw points on the fitted model, which the engine turns into the
0-100 score above.
What would make this benign: the SPF, DKIM, DMARC result(s) would be explained by a forwarding
list or a mailing list that rewrites the envelope, and by a domain that publishes no policy...
What to do next: Quarantine the message, then check whether anyone in the mailbox opened it...
```

Every number is read off the analysis - each signal's points and its own
contribution to the score, the raw point total, the model, the verdict and the
action - and the signals that argued *against* the verdict are shown in their own
block, because a tool that only lists what convicted the message is not
explaining anything. A test asserts the paragraph changes when the analysis does.

## Adding a test

A new test file changes the number the suite collects, and that number is stated in two places: the
README line and the page. So adding tests is a two-file change - `python3 scripts/test_count.py
--write`, then `python3 scripts/render_published_numbers.py --write`. CI catches a miss either way,
but it catches it as two failures in two different checks, and the connection between them is not
obvious from either message.
