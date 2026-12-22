# Dataset

PhishScope is measured on three public corpora. None of them are vendored in
this repository: `scripts/pack_corpus.py` reads them from `data/raw/`, writes a
flat pack under `data/pack/`, and `eval/corpus_manifest.json` records every
message with its label, source and split.

## Sources

| Source | What it is | Messages used | Label | Licence |
| --- | --- | ---: | --- | --- |
| [phishing_pot](https://github.com/rf-peixoto/phishing_pot) | Real phishing mail collected by one maintainer from long-exposed addresses, 2024-2026. Includes original SMTP headers, `Authentication-Results`, SPF/DKIM/DMARC outcomes, attachments. | 5,995 of 10,166 files (the first 6,000 in repository order; 5 duplicates dropped) | phishing | see the upstream repository's LICENSE |
| [Nazario phishing corpus](https://monkey.org/~jose/phishing/) | Hand-classified phishing mail, 2005-2015, five mbox files. Earlier mailboxes are partly anonymised. | 4,250 of 5,010 messages (760 duplicates across mailboxes) | phishing | CC-BY-4.0, attribution to Jose Nazario |
| [SpamAssassin public corpus](https://spamassassin.apache.org/old/publiccorpus/) — `easy_ham`, `easy_ham_2`, `hard_ham` | Legitimate mail from 2002-2003, including mailing lists and newsletters. `hard_ham` is deliberately spam-like. | 4,114 | ham | Apache-2.0 |
| [Apache public list archives](https://lists.apache.org/) — `modern_ham` | 2024-2026 mailing-list mail from 13 public ASF lists: release notes, support threads, patches, JIRA and GitHub notifications. Sampled on a fixed list/month grid with a fixed seed; every message's source URL and SHA-256 is in `eval/modern_ham_manifest.json`. | 581 | ham | ASF Public Forum Archive Policy — posted mail is published without conditions and third parties may copy and share it; copyright stays with each sender |
| SpamAssassin public corpus — `spam`, `spam_2` | Bulk spam from 2003-2005. Mostly advertising, not credential phishing. | 1,846 | spam | Apache-2.0 |

Total after de-duplication: **16,786 messages**.

## Download

```bash
mkdir -p data/raw && cd data/raw
git clone --depth 1 https://github.com/rf-peixoto/phishing_pot
for f in phishing0 phishing1 phishing2 phishing3 20051114; do curl -O "https://monkey.org/~jose/phishing/$f.mbox"; done
for f in 20030228_easy_ham 20030228_easy_ham_2 20030228_hard_ham 20030228_spam 20050311_spam_2; do curl -O "https://spamassassin.apache.org/old/publiccorpus/$f.tar.bz2"; tar -xjf "$f.tar.bz2"; done
```

## Rules applied

- **De-duplication.** A message is a duplicate when the hash of (From address, normalised subject, first 256 KB of body with whitespace collapsed) has been seen. Duplicates are dropped, never relabelled.
- **Truncation.** Messages longer than 200 KB are truncated when packed; 2,120 phishing_pot messages hit that limit. Attachment hashes in the evaluation therefore describe the truncated payload.
- **Split.** `phishscope/corpus.py` groups by (registrable From domain, first six words of the normalised subject) and assigns dev/test by hashing that group: groups whose hash falls in the first 70% are dev, the rest test. Near-identical campaign variants therefore cannot straddle the split. Result: 11,670 dev / 5,116 test (4,925 of the test rows predate the `modern_ham` slice).
- **Labels.** Labels come from the corpus, not from this project. `phishing` is positive; `ham` and `spam` are negatives.

## Known biases

- **Era gap.** The negatives are 2002-2005 mail; the positives are mostly 2024-2026. Any model can exploit that. PhishScope excludes era-proxy evidence codes from its fitted weights and publishes cross-corpus results so the effect is visible rather than hidden.
- **Modern ham is mailing-list mail only.** `modern_ham` is real 2024-2026 mail and is reported as its own row, but it is developer and user list traffic. No public, licence-clear corpus of modern *consumer* mail exists: Eclipse Open Datasets' mailing-list dump advertises CC BY-SA 4.0 but its download URLs are dead, the Webis Gmane corpus stops at 2019, and the Kaggle/Hugging Face email sets are either 2002-2005 mail again or phishing-only. Measuring precision on receipts, shipping notifications, account alerts and brand marketing would need an opt-in donated-mailbox corpus under a written licence, or a provider sample set under a data agreement.
- **Label noise.** Both phishing corpora are hand-classified; Nazario's README says it may contain errors.
- **Sampling.** phishing_pot is capped at 6,000 files to keep the pack small. The cap is by repository order, not by campaign.
