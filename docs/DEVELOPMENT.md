# Development log

The dated record of what was built and measured. The README keeps the current state of the tool; this file keeps the history.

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

