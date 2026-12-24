# Messages the MISP export is measured on

Twenty-five real phishing messages, committed so that the measurement in
`eval/results/misp_export.json`, the README and the facts page are taken from
the same bytes every time, on every machine and in CI.

They are drawn from the [Jose Nazario phishing corpus](https://monkey.org/~jose/phishing/)
(CC BY 4.0, attribution to Jose Nazario), unmodified, one every 169 records of
the phishing-labelled mail in `data/pack`, so the set is not the first 25 and
not the easiest 25. `manifest.json` records each file's corpus id, source,
sha256 and size; `scripts/check_misp_export.py` refuses to run if a file no
longer matches its hash, so a fixture cannot be swapped without the number
moving with it.

The corpus is published by its author for research. The messages are kept here
only as input for the analyser's export check.
