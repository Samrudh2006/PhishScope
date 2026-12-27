"""Campaign grouping: the keys, and the two ways it could go wrong.

The keys are the whole feature, so they are tested against real messages from
the committed gate pack rather than against constructed ones: a constructed
message only proves the test author's idea of a phishing mail.
"""

from __future__ import annotations

import gzip
import json
import os

import pytest

from phishscope import campaign
from phishscope.analyzer import analyze_bytes
from phishscope.eml import parse_email

PACK = os.path.join(os.path.dirname(__file__), "fixtures", "gate_pack.jsonl.gz")


def _pack() -> list[dict]:
    with gzip.open(PACK, "rt", encoding="utf-8") as fh:
        return [json.loads(line) for line in fh if line.strip()]


@pytest.fixture(scope="module")
def pack() -> list[dict]:
    return _pack()


def _rows(pack, label: str, limit: int = 12) -> list[dict]:
    out = []
    for index, row in enumerate(pack):
        if row["label"] != label:
            continue
        analysis = analyze_bytes(row["raw"].encode())
        out.append(
            {
                "id": f"{label}-{index}",
                "keys": campaign.keys(analysis),
                "label": label,
                "score": analysis.score,
                "subject": analysis.parsed.subject,
            }
        )
        if len(out) >= limit:
            break
    return out


def test_keys_are_stable(pack):
    raw = pack[0]["raw"].encode()
    assert campaign.keys(analyze_bytes(raw)) == campaign.keys(analyze_bytes(raw))


def test_two_different_messages_get_different_keys(pack):
    """The bar: two genuinely different inputs, two genuinely different results."""
    phish = _rows(pack, "phishing", 2)
    ham = _rows(pack, "ham", 2)
    first, second = phish[0]["keys"], phish[1]["keys"]
    assert first != second
    assert phish[0]["score"] != ham[0]["score"] or phish[0]["keys"] != ham[0]["keys"]
    campaigns = campaign.cluster(phish + ham)
    assert len(campaigns) >= 2


def test_tracker_path_is_not_a_key():
    assert campaign.path_template("https://x.co/track/abc123") == ""
    assert campaign.path_template("https://x.co/en_US/i/scr/pixel.gif") == ""
    assert campaign.path_template("https://x.co/") == ""
    # a page path with per-send ids collapsed is a key
    assert campaign.path_template("https://x.co/secure/Login-8842.aspx") == "/secure/login-<n>.aspx"
    assert campaign.path_template("https://x.co/wp-content/plugins/login/verify.php")


def test_subject_stem_strips_the_parts_that_change():
    stem = campaign.subject_stem("Re: Fwd: [Bulk] Your Invoice 8842 (#AB12CD) March 2026")
    assert "re" not in stem.split()
    assert "8842" not in stem
    assert "march" not in stem
    assert campaign.subject_stem("Hi") == ""


def test_a_structural_stub_is_not_a_kit_key():
    """A body the walker finds no text in must not name a kit."""
    raw = (
        b"From: a@b.example\r\nSubject: x\r\nContent-Type: text/html\r\n\r\n"
        b"<html><body><table><tr><td><img src='a.gif'></td></tr></table></body></html>"
    )
    analysis = analyze_bytes(raw)
    assert "kit" not in campaign.keys(analysis)


def test_subject_alone_does_not_group_across_senders():
    items = [
        {"id": "a", "keys": {"subject": "notification of limited account access", "sender": "a.example"}},
        {"id": "b", "keys": {"subject": "notification of limited account access", "sender": "b.example"}},
        {"id": "c", "keys": {"subject": "notification of limited account access", "sender": "a.example"}},
    ]
    campaigns = campaign.cluster(items)
    sizes = sorted(c["size"] for c in campaigns)
    assert sizes == [1, 2]


def test_a_copied_kit_groups_across_senders():
    items = [
        {"id": "a", "keys": {"kit": "k1", "sender": "a.example"}},
        {"id": "b", "keys": {"kit": "k1", "sender": "b.example"}},
        {"id": "c", "keys": {"kit": "k2", "sender": "c.example"}},
    ]
    campaigns = campaign.cluster(items)
    assert [c["size"] for c in campaigns] == [2, 1]
    assert campaigns[0]["evidence"] == {"kit": "k1"}


def test_cluster_is_order_independent():
    items = _rows(_pack(), "phishing", 8)
    forward = campaign.cluster(items)
    backward = campaign.cluster(list(reversed(items)))
    assert [(c["id"], c["size"], sorted(c["members"])) for c in forward] == [
        (c["id"], c["size"], sorted(c["members"])) for c in backward
    ]


def test_no_campaign_in_the_gate_pack_holds_both_labels(pack):
    """The measured over-merge: zero mixed campaigns, and it stays zero."""
    rows = []
    for index, row in enumerate(pack):
        analysis = analyze_bytes(row["raw"].encode())
        rows.append({"id": str(index), "keys": campaign.keys(analysis), "label": row["label"]})
    mixed = [c for c in campaign.cluster(rows) if len(c["labels"]) > 1]
    assert mixed == []
