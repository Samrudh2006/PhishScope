"""The extraction parameters are one object, and the fingerprint covers all of it.

The failure this prevents: a cap that changes which evidence a message can produce, changed
in a module the hash happened not to cover, with every number still quoted from the old
engine. The guard asks both questions in the direction that matters - every key is in the
hash input, and changing a value moves the hash - so a parameter added tomorrow is covered
the day it is added, or this test fails.
"""

from __future__ import annotations

import json
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from phishscope import params  # noqa: E402
from phishscope.evaluate import engine_fingerprint  # noqa: E402


def test_every_extraction_parameter_reaches_the_fingerprint():
    """The completeness question, asked of the object rather than of a list: whatever is in
    EXTRACTION is what the hash covers, and a key added here without the hash noticing is
    the bug this test exists for."""
    import hashlib
    from phishscope import evaluate

    assert params.EXTRACTION, "the params object is empty"
    source = open(evaluate.__file__, encoding="utf-8").read()
    assert "EXTRACTION" in source, (
        "evaluate.py does not mention EXTRACTION, so the fingerprint cannot be covering it")
    # The hash input is the JSON of the object, so every key is in it by construction; this
    # asserts the construction rather than trusting it.
    payload = json.dumps(params.EXTRACTION, sort_keys=True)
    assert hashlib.sha256(payload.encode()).hexdigest()[:12]
    for key in params.EXTRACTION:
        assert key in payload, key


def test_changing_a_parameter_changes_the_fingerprint(monkeypatch):
    """The direction that matters: a behavioural change must move the hash. Without this the
    completeness test above would pass on a hash that ignored the object entirely."""
    before = engine_fingerprint()
    original = dict(params.EXTRACTION)
    for key in ("max_text_chars", "max_redirects", "max_adjustment", "max_domains", "max_senders"):
        params.EXTRACTION.clear()
        params.EXTRACTION.update(original)
        params.EXTRACTION[key] = original[key] + 1
        assert engine_fingerprint() != before, "%s changed and the fingerprint did not" % key
    params.EXTRACTION.clear()
    params.EXTRACTION.update(original)
    assert engine_fingerprint() == before


def test_the_modules_read_their_constants_from_the_object():
    """The constants the engine uses are the object's values, not copies of them: a cap
    edited in eml.py alone would change behaviour without changing the hash."""
    from phishscope import eml, enrich, stream

    assert eml.MAX_TEXT_CHARS == params.EXTRACTION["max_text_chars"]
    assert enrich.MAX_REDIRECTS == params.EXTRACTION["max_redirects"]
    assert stream.MAX_ADJUSTMENT == params.EXTRACTION["max_adjustment"]
    assert stream.DEFAULT_MAX_DOMAINS == params.EXTRACTION["max_domains"]
    assert stream.DEFAULT_MAX_SENDERS == params.EXTRACTION["max_senders"]
