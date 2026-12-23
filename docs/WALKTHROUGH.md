# You are on shift: one phishing message, start to finish

This is not a manual. It is one shift, one message, and every command in the
order you would run it. Follow it once with the sample file open beside you and
you have done the job.

The message: a colleague forwards you `phish-spf_none.eml` from the helpdesk
queue. "This one looks off, can you check it." That is all the context you get.
It is also all you need.

Everything below is real output from this repository, not an illustration.

## 1. Look before you run anything

Open the file. A forwarded `.eml` is just text, and the top of it is a confession
or it is nothing.

```text
From: MashreqAlert <postmaster@mg.demo-salon.ru>
Return-Path: <bounce+691481.cabe6e-phishing@pot=hotmail.com@mail.red-collar.ru>
Subject: update your KYC on your profile
Date: Wed, 16 Aug 2023 00:30:00 +0000
```

Three things to notice, and you have not run a tool yet. It claims to be a bank.
The display name says Mashreq; the actual address is a `mg.` bulk-mail subdomain
of `demo-salon.ru`. And the Return-Path contains the word `phishing`, plus a
`pot=hotmail.com` bounce tag, on a *different* domain again (`red-collar.ru`).

That last one is the interesting kind of wrong: a real sender's bounce address
lives on their own domain. A message that bounces through a domain it does not
own is being sent by something that expects to be rejected.

## 2. Run the triage

```bash
phishscope scan phish-spf_none.eml
```

```text
==========================================================================
PhishScope triage  100/100  [############################]  MALICIOUS
==========================================================================
source      : phish-spf_none.eml
from        : MashreqAlert <postmaster@mg.demo-salon.ru>
reply-to    : -
return-path : bounce+691481.cabe6e-phishing@pot=hotmail.com@mail.red-collar.ru
subject     : update your KYC on your profile
date        : Wed, 16 Aug 2023 00:30:00 +0000
message-id  : <20230816003000.3ce6a04d91e4337e@mail.red-collar.ru>

Authentication
  SPF   : none  (identity mail.red-collar.ru)
  DKIM  : fail  signatures=1 aligned=False
  DMARC : none  (action=none)

Links (17 total, 8 flagged)
  [ 9] contentdelivery.mashreqbank.com
        - path references 'facebook' on a non-facebook domain
  ...
  [ 5] contentdelivery.mashreqbank.com
        - credential-harvest wording in path: login
```

100 out of 100, malicious. Before you believe the number, read the sections under
it, because the number is only a summary of them.

**Authentication.** `SPF: none` means the sending domain published no SPF record,
so nobody has ever said which servers may send its mail. `DKIM: fail, aligned=False`
means the signature did not verify *and* it was not even signing the domain in the
From header. `DMARC: none` means there is no policy to enforce either. A real bank
has all three. Note what this does not prove on its own: plenty of small legitimate
senders publish nothing, so "no SPF" is a fact about the domain's hygiene, not about
this message.

**Links.** The URL engine found the thing a human would miss. 17 links, 8 flagged,
and the strongest flag is a link on a bank's own domain carrying a path that
references `facebook`, `linkedin`, `instagram` and `twitter`. Real links do not do
that. That pattern is a redirect-and-tracking path borrowed from somewhere else and
left in place, and it is worth 9 points on its own. A path saying `login` adds
credential-harvest wording on top.

Now the two facts together: a bank's domain, with social-media paths in the URL,
sent from a bulk subdomain of a salon, bouncing through a third domain, with no
authentication published anywhere. One of those is an accident. Four is a campaign.

## 3. Get the paragraph you would have written yourself

```bash
phishscope explain phish-spf_none.eml
```

```text
Verdict malicious, score 100: update your KYC on your profile from postmaster@mg.demo-salon.ru
The engine's action: Quarantine and report to the security team.
What raised the score (8 signal(s), strongest first):
  - risky_url (url, 9 point(s), +4.20 to the score): riskiest link contentdelivery.mashreqbank.com: path references 'facebook' on a non-facebook domain
  - spf_none (auth, 2 point(s), +3.99 to the score): no SPF record result for the envelope sender
  - dkim_unaligned (auth, 6 point(s), +3.54 to the score): DKIM signs a domain unrelated to the From header
  - compauth_fail (auth, 10 point(s), +2.61 to the score): Outlook composite authentication failed
  - dmarc_none (auth, 2 point(s), +1.93 to the score): no DMARC verdict (none)
  - html_only (content, 2 point(s), +1.51 to the score): HTML-only message with no plain-text part
  - suspicious_vocabulary (content, 10 point(s), +0.96 to the score): 9 phishing-associated words in 110 words (8.2 per 100)
  - dkim_fail (auth, 8 point(s), +0.91 to the score): DKIM signature failed verification at the receiver
What argued the other way (2 signal(s)):
  - return_path_mismatch (auth): Return-Path domain red-collar.ru differs from From domain demo-salon.ru, -0.78 to the score
  - many_link_domains (content): links span 8 domains, -0.78 to the score
The signals above sum to 15.29 raw points on the fitted model, which the engine turns into the 0-100 score above.
What would make this benign: the SPF, DKIM, DMARC result(s) would be explained by a forwarding list or a mailing list that rewrites the envelope, and by a domain that publishes no policy. Check the sender's own DNS before believing the failure.
What to do next: Quarantine the message, then check whether anyone in the mailbox opened it or followed a link - a delivered phish is a different incident from a blocked one. Report the sender domain to whoever runs the mail gateway, and look for the same subject or the same link in other mailboxes.
```

Read the "argued the other way" block before the rest. Two signals pushed this
message *down*, and one of them is the Return-Path mismatch you spotted by eye.
The engine gave it a negative contribution because a mismatched bounce address is
also what a legitimate mailing list looks like. It weighed your evidence and
discounted it, and it says so where you can see it.

That is the difference between an explanation and a case for the prosecution. If
you only ever read the first block, you will over-trust the tool on the message
where the discount mattered more than it does here.

## 4. Decide, and write it down

Verdict malicious. Quarantine. But the ticket is not "malicious, 100". Write the
evidence, because the next person needs to check your work:

> Quarantined. Claims to be Mashreq; actually sent from `mg.demo-salon.ru` via
> Return-Path on `red-collar.ru`. SPF none, DKIM fail and unaligned, DMARC none.
> 8 of 17 links flagged, strongest is a Mashreq domain carrying `facebook`/
> `linkedin` paths (redirect path reuse). No mailbox deliveries seen yet.

Then do the second half of the job, the half the score cannot do for you: check
whether anyone received it before it was quarantined. A blocked phish is a
triage note. A delivered phish is an incident with a clock on it.

## 5. The trap: the message that scores high and is fine

Run the same two commands on a legitimate message:

```bash
phishscope scan ham-credential_request.eml
```

```text
PhishScope triage   34/100  [##########..................]  BENIGN
source      : ham-credential_request.eml
from        : Robert Elz <kre@munnari.OZ.AU>
subject     : Re: New Sequences Window
```

34, benign. Now `explain` it and read the last two lines:

```text
What would change this verdict: this message carries no SPF, DKIM or DMARC result, so nothing about the sender's domain was checked. The score rests on content alone, and a content-only score is the easiest kind to be wrong about.
What to do next: No action needed.
```

That sentence is the tool telling you how much of its own verdict to trust. This
message is a 2002 mailing-list reply: real, harmless, and completely
unauthenticated, because in 2002 nobody published SPF. A content-only score can
only ever be a guess about intent.

The reverse case is the one that costs you: a message with content signals and no
authentication is a coin flip you are being asked to call. When the paragraph says
"nothing about the sender's domain was checked", go and check it yourself, or find
out whether the recipient knows the sender. `docs/FALSE-POSITIVES.md` has the
per-flag numbers for exactly this reason.

## 6. When it is a hundred messages, not one

One message is the training case. The shift is a queue.

```bash
phishscope scan-dir ./mailbox-export --format json > triage.json
phishscope scan-dir ./mailbox-export --fail-on 70   # exit 1 if anything scores >= 70
```

Sort by score, work the top down, and stop when the score stops meaning anything:
everything above about 70 is worth a person's eyes, most of what sits between 40
and 70 is a judgment call you will make on sender history rather than on the
message, and the long tail of 20s is noise. `--fail-on` is for the CI case: gate a
mail-gateway test corpus, or a rule change, on nothing regressing past a cutoff.

## What you should be able to do now

- Read a `.eml` header and find the sender's real domain in under a minute.
- Run `scan` and read the authentication block without being fooled by a single
  missing mechanism.
- Use `explain` to see what argued *for* and *against*, and to learn when the
  tool is guessing.
- Write a ticket note someone else can verify.
- Recognize the two failure modes: a high content-only score, and a low score on a
  message whose domain is unauthenticated.
