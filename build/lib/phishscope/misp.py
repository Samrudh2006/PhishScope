"""Take a PhishScope finding into MISP as an event an analyst can pull.

A SOC that already runs MISP wants indicators where it looks for them, not in a
PDF. This builds a MISP event from the analysis: one attribute per observable
the finding produced, tagged with the verdict and with the evidence codes that
fired, so the event carries both the indicators and the reason they are there.

The event is plain JSON built here rather than through PyMISP, for the same
reason the Sigma and STIX exports are hand-built: the tool has no third-party
runtime dependency, and the thing that has to agree with MISP is the output, not
the library. `scripts/check_misp_export.py` is the other half of that pair: it
parses every event this produces with PyMISP and checks every attribute against
MISP's own type and category matrix, so a wrong pair fails there rather than in
somebody's instance.

    python3 -c "from phishscope import misp; ..."
"""

from __future__ import annotations

import hashlib
import json
import uuid

# MISP's own vocabulary: which attribute type belongs in which category.
# scripts/check_misp_export.py verifies every pair against PyMISP's copy of the
# MISP matrix, so this table is checked, not trusted.
CATEGORY_FOR_TYPE = {
    "domain": "Network activity",
    "hostname": "Network activity",
    "url": "Network activity",
    "ip-dst": "Network activity",
    "ip-src": "Network activity",
    "sha256": "Payload delivery",
    "sha1": "Payload delivery",
    "md5": "Payload delivery",
    "filename": "Payload delivery",
    "email-src": "Network activity",
    "email-subject": "Other",
}

# MISP threat levels: 1 high, 2 medium, 3 low, 4 undefined.
THREAT_LEVEL = {"malicious": "1", "suspicious": "2", "benign": "4"}

MISP_NAMESPACE = uuid.UUID("2b7f9c31-8a4d-5e12-b3c7-6d5f8a9b0c11")


def _uuid_for(analysis, kind: str, extra: str = "") -> str:
    seed = "%s|%s|%s" % (getattr(analysis, "message_id", "") or getattr(analysis, "source", ""), kind, extra)
    return str(uuid.uuid5(MISP_NAMESPACE, seed))


def _observables(analysis) -> list[tuple[str, str, str]]:
    """(misp type, value, note) for every indicator the analysis produced."""
    from .export import _observables as stix_observables

    rows: list[tuple[str, str, str]] = []
    for row in stix_observables(analysis):
        kind = row["type"]
        value = str(row["value"]).strip()
        if not value:
            continue
        if kind == "domain-name":
            rows.append(("domain", value, row.get("note", "")))
        elif kind == "url":
            rows.append(("url", value, row.get("note", "")))
        elif kind == "ipv4-addr":
            rows.append(("ip-dst", value, row.get("note", "")))
        elif kind == "file":
            digest = value.split(":")[-1].lower()
            if len(digest) == 64:
                rows.append(("sha256", digest, row.get("note", "")))
        elif kind == "email-addr":
            rows.append(("email-src", value, row.get("note", "")))
    # A finding with no observable is still a finding: the sender is the thing to
    # block, so it becomes the attribute rather than an empty event.
    if not rows:
        sender = getattr(getattr(analysis, "parsed", None), "from_address", "") or ""
        if sender:
            rows.append(("email-src", sender.strip().lower(), "sender of the flagged message"))
    return rows


def to_misp(analysis) -> dict:
    """One MISP event for one analysed message."""
    verdict = getattr(analysis, "verdict", "suspicious")
    subject = (getattr(getattr(analysis, "parsed", None), "subject", "") or "").strip()
    info = "PhishScope %s: %s" % (verdict, subject[:120] or "(no subject)")
    attributes = []
    for kind, value, note in _observables(analysis):
        attribute = {
            "uuid": _uuid_for(analysis, "attribute", "%s:%s" % (kind, value)),
            "type": kind,
            "category": CATEGORY_FOR_TYPE[kind],
            "value": value,
            "to_ids": verdict == "malicious",
            "disable_correlation": False,
            "comment": note[:255],
            "distribution": "5",
        }
        attributes.append(attribute)

    tags = [{"name": "phishscope:verdict=\"%s\"" % verdict}]
    for finding in getattr(analysis, "findings", []) or []:
        code = getattr(finding, "code", "")
        if code:
            tags.append({"name": "phishscope:evidence=\"%s\"" % code})
    seen = set()
    unique_tags = []
    for tag in tags:
        if tag["name"] in seen:
            continue
        seen.add(tag["name"])
        unique_tags.append(tag)

    return {
        "Event": {
            "uuid": _uuid_for(analysis, "event"),
            "info": info,
            "distribution": "0",
            "threat_level_id": THREAT_LEVEL.get(verdict, "2"),
            "analysis": "2",
            "published": False,
            "Attribute": attributes,
            "Tag": unique_tags,
        }
    }


def dumps(analysis) -> str:
    return json.dumps(to_misp(analysis), indent=2, sort_keys=True) + "\n"


def sha256(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()
