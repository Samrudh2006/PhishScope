# Sample message

`huntington-bank-phish.eml` is a real phishing message, not a fixture written
for this page. It is message 69 of `phishing0.mbox` from the
[Jose Nazario phishing corpus](https://monkey.org/~jose/phishing/) (CC BY 4.0,
attribution to Jose Nazario), downloaded unmodified.

- sha256 `ec8606377de44a85811a41580bb6d8f9f6f1cb6450268e6371b1c2a36b7a2b16`
- 3,861 bytes
- corpus id `nazario_0:phishing0.mbox#69`, the same id the console's Replay
  shows for this message, at the same score

The console's **Load sample message** button fetches this file and runs it
through the engine in the browser, so the score shown live is the score the
Replay recorded from the same bytes. Reproduce it without a browser:

    python3 -m phishscope scan docs/samples/huntington-bank-phish.eml

The corpus is published by its author for research. The message is kept here
only as a sample input for the analyser.
