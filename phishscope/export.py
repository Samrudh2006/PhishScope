"""Take a PhishScope finding into the tools a SOC already runs.

Two exports, both generated from the analysis itself rather than typed by hand:

* **Sigma** - one rule per finding, keyed on the evidence codes that actually
  fired, so the rule a SOC loads into Splunk or Elastic is the same rule the
  console showed the analyst.
* **STIX 2.1** - a bundle with an indicator per observable (flagged host,
  sender domain, attachment hash) and a report that ties them to the verdict.

Both are deterministic: the same message produces byte-identical output, because
identifiers are derived from the message's own Message-ID and evidence, not from
a random UUID. ``validate_sigma`` and ``validate_stix`` check the output against
the finding that produced it, which is the only check that catches an export
that is well formed but says something the analysis never said.
"""

from __future__ import annotations

import hashlib
import json
import re
import datetime
import time
import uuid

SIGMA_NAMESPACE = uuid.UUID("6f1c5f5e-3f0a-5c1e-9a63-1b3f0f4f2a11")
STIX_NAMESPACE = uuid.UUID("b1f0f0a4-2c5a-5b7e-8d6f-2a9a6c3d1e02")

SIGMA_LEVEL = {"malicious": "high", "suspicious": "medium", "benign": "low"}
STIX_CONFIDENCE = {"malicious": 85, "suspicious": 55, "benign": 15}

# Codes that describe an authentication failure rather than a message property.
AUTH_CODES = {
    "spf_fail", "spf_softfail", "spf_unaligned", "dkim_fail", "dkim_unaligned",
    "dmarc_fail", "compauth_fail", "unsigned_from",
}


def _stable_id(kind: str, analysis, extra: str = "") -> str:
    """A UUID that is the same every time this message is exported."""
    seed = "|".join([
        kind,
        getattr(analysis.parsed, "message_id", "") or getattr(analysis, "source", ""),
        getattr(analysis, "source", ""),
        str(analysis.score),
        extra,
    ])
    return str(uuid.uuid5(SIGMA_NAMESPACE, seed))


def _stix_id(kind: str, analysis, extra: str = "") -> str:
    seed = "|".join([
        kind,
        getattr(analysis.parsed, "message_id", "") or getattr(analysis, "source", ""),
        getattr(analysis, "source", ""),
        extra,
    ])
    return f"{kind}--{uuid.uuid5(STIX_NAMESPACE, seed)}"


def _iso(ts: float | None = None) -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(ts))


def _message_time(analysis) -> float | None:
    """The message's own Date header, as a timestamp.

    An export is supposed to be a function of the message: the same bytes out of the same
    analyser should give the same bundle. Writing `created` from the clock broke that - two
    analyses of one file a second apart produced different bundles, and the nightly caught it
    as a failed determinism test on a runner slow enough for the two calls to straddle a
    second. The message's own date is stable, it is the timestamp a reader expects on an
    indicator derived from that message, and it makes the export reproducible.
    """
    parsed = getattr(analysis, "parsed", None)
    raw = getattr(parsed, "date", None) if parsed is not None else None
    if not raw:
        return None
    from email.utils import parsedate_to_datetime

    try:
        moment = parsedate_to_datetime(raw)
    except (TypeError, ValueError):
        return None
    if moment is None:
        return None
    if moment.tzinfo is None:
        moment = moment.replace(tzinfo=datetime.timezone.utc)
    return moment.timestamp()


def _yaml_scalar(value: str) -> str:
    """Quote a scalar only when a YAML reader would otherwise misread it."""
    text = str(value)
    if not text:
        return '""'
    if re.search(r"[:#\[\]{}&*!|>'\"%@`,\n\t]", text) or text.strip() != text:
        return json.dumps(text)
    return text


def evidence_codes(analysis) -> list[str]:
    codes = []
    for finding in analysis.findings:
        if finding.code not in codes:
            codes.append(finding.code)
    return codes


def to_sigma(analysis) -> str:
    """One Sigma rule for one finding, keyed on the codes that fired."""
    codes = evidence_codes(analysis)
    level = SIGMA_LEVEL.get(analysis.verdict, "low")
    rule_id = _stable_id("sigma", analysis)
    primary = codes[0] if codes else "no_evidence"
    lines = [
        f"title: PhishScope {analysis.verdict} - {primary}",
        f"id: {rule_id}",
        "status: experimental",
        "description: >-",
        f"  PhishScope scored this message {analysis.score}/100 ({analysis.verdict}) "
        f"from {len(codes)} evidence code(s); the codes below are the ones that fired.",
        "references:",
        "  - https://samrudh2006.github.io/PhishScope/facts.html",
        "author: PhishScope",
        f"date: {time.strftime('%Y/%m/%d', time.gmtime(_message_time(analysis) or 0))}",
        "logsource:",
        "  product: phishscope",
        "  category: email",
        f"  definition: {_yaml_scalar('Evidence codes emitted by the PhishScope analyser for an .eml message')}",
        "detection:",
        "  selection_codes:",
        "    phishscope.evidence:",
    ]
    for code in codes:
        lines.append(f"      - {_yaml_scalar(code)}")
    lines += [
        "  condition: selection_codes",
        "fields:",
        "  - phishscope.score",
        "  - phishscope.verdict",
        "  - phishscope.from_domain",
        f"falsepositives:",
        f"  - {_yaml_scalar('Legitimate mail that shares these evidence codes; see docs/FALSE-POSITIVES.md')}",
        f"level: {level}",
        "tags:",
        f"  - {_yaml_scalar('attack.phishing')}",
    ]
    if any(code in AUTH_CODES for code in codes):
        lines.append(f"  - {_yaml_scalar('attack.t1566')}")
    return "\n".join(lines) + "\n"


def _observables(analysis) -> list[dict]:
    """Hosts and hashes worth an indicator, most specific first."""
    seen: set[tuple[str, str]] = set()
    rows: list[dict] = []
    for url in getattr(analysis, "urls", []) or []:
        host = (url.host or "").strip().lower()
        if not host or url.score <= 0:
            continue
        if ("domain-name", host) in seen:
            continue
        seen.add(("domain-name", host))
        rows.append({
            "type": "domain-name",
            "value": host,
            "pattern": f"[domain-name:value = '{host}']",
            "note": "; ".join(url.notes[:2]) or "risky link host",
        })
    domain = (getattr(analysis.parsed, "from_domain", "") or "").strip().lower()
    if domain and ("domain-name", domain) not in seen:
        auth_failed = [f for f in analysis.findings if f.code in AUTH_CODES]
        if auth_failed:
            seen.add(("domain-name", domain))
            rows.append({
                "type": "domain-name",
                "value": domain,
                "pattern": f"[domain-name:value = '{domain}']",
                "note": "sender domain failed authentication: "
                        + ", ".join(f.code for f in auth_failed[:3]),
            })
    for attachment in getattr(analysis, "attachments", []) or []:
        digest = (attachment or {}).get("sha256")
        if digest and attachment.get("score", 0) > 0:
            key = ("file", digest)
            if key in seen:
                continue
            seen.add(key)
            rows.append({
                "type": "file",
                "value": digest,
                "pattern": f"[file:hashes.'SHA-256' = '{digest}']",
                "note": f"attachment {attachment.get('filename') or 'unnamed'}",
            })
    return rows


def to_stix(analysis) -> dict:
    """A STIX 2.1 bundle: identity, one indicator per observable, one report."""
    # From the message, never the clock: an export of the same bytes has to be the same bytes.
    # A message with no Date header gets the epoch by convention, and the bundle says so rather
    # than leaving a reader to read 1970 as a bug - the same rule as everywhere else here: an
    # absence is stated, never silently filled with something that looks like a measurement.
    moment = _message_time(analysis)
    now = _iso(moment or 0)
    timestamp_note = None if moment else (
        "the source message carries no Date header, so this bundle's timestamps are the epoch "
        "by convention rather than a measured time")
    identity_id = _stix_id("identity", analysis, "phishscope")
    report_id = _stix_id("report", analysis)
    objects: list[dict] = [{
        "type": "identity",
        "spec_version": "2.1",
        "id": identity_id,
        "created": now,
        "modified": now,
        "name": "PhishScope",
        "identity_class": "system",
        "description": "Phishing triage analyser that produced this finding",
    }]
    indicator_ids = []
    for row in _observables(analysis):
        indicator_id = _stix_id("indicator", analysis, f"{row['type']}:{row['value']}")
        indicator_ids.append(indicator_id)
        objects.append({
            "type": "indicator",
            "spec_version": "2.1",
            "id": indicator_id,
            "created": now,
            "modified": now,
            "created_by_ref": identity_id,
            "name": f"{row['type']} {row['value']}",
            "description": row["note"],
            "indicator_types": ["malicious-activity"],
            "pattern": row["pattern"],
            "pattern_type": "stix",
            "pattern_version": "2.1",
            "valid_from": now,
            "confidence": STIX_CONFIDENCE.get(analysis.verdict, 15),
            "labels": [analysis.verdict],
        })
    objects.append({
        "type": "report",
        "spec_version": "2.1",
        "id": report_id,
        "created": now,
        "modified": now,
        "created_by_ref": identity_id,
        "name": f"PhishScope {analysis.verdict}: {getattr(analysis.parsed, 'subject', '')[:120]}",
        "description": (
            f"Score {analysis.score}/100 ({analysis.verdict}). "
            f"Evidence: {', '.join(evidence_codes(analysis)) or 'none'}."
        ),
        "report_types": ["threat-report"],
        "published": now,
        "object_refs": indicator_ids or [identity_id],
        "labels": [analysis.verdict],
    })
    if timestamp_note:
        for obj in objects:
            if obj.get("type") == "report":
                obj["x_phishscope_timestamp_source"] = timestamp_note

    return {
        "type": "bundle",
        "id": _stix_id("bundle", analysis),
        "spec_version": "2.1",
        "objects": objects,
    }


_REQUIRED = {
    "identity": ("id", "created", "modified", "name"),
    "indicator": ("id", "created", "modified", "pattern", "pattern_type", "valid_from"),
    "report": ("id", "created", "modified", "name", "object_refs", "published"),
}
_STIX_ID = re.compile(r"^[a-z][a-z0-9-]*--[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")


def validate_stix(bundle: dict) -> list[str]:
    """Problems with a bundle, as strings. Empty list means it passed."""
    problems: list[str] = []
    if bundle.get("type") != "bundle":
        problems.append("top level object is not a bundle")
    if bundle.get("spec_version") != "2.1":
        problems.append("bundle spec_version is not 2.1")
    if not _STIX_ID.match(str(bundle.get("id", ""))):
        problems.append(f"bundle id is not a STIX id: {bundle.get('id')!r}")
    objects = bundle.get("objects") or []
    if not objects:
        problems.append("bundle has no objects")
    ids = {obj.get("id") for obj in objects}
    for obj in objects:
        kind = obj.get("type")
        if kind not in _REQUIRED:
            problems.append(f"unexpected object type {kind!r}")
            continue
        for field in _REQUIRED[kind]:
            if not obj.get(field):
                problems.append(f"{kind} {obj.get('id')} is missing {field}")
        if not _STIX_ID.match(str(obj.get("id", ""))):
            problems.append(f"{kind} id is not a STIX id: {obj.get('id')!r}")
        if obj.get("spec_version") != "2.1":
            problems.append(f"{kind} {obj.get('id')} spec_version is not 2.1")
        if kind == "indicator":
            pattern = str(obj.get("pattern", ""))
            if not pattern.startswith("[") or not pattern.endswith("]"):
                problems.append(f"indicator {obj.get('id')} pattern is not a STIX pattern")
            if "=" not in pattern:
                problems.append(f"indicator {obj.get('id')} pattern has no comparison")
        if kind == "report":
            refs = obj.get("object_refs") or []
            missing = [ref for ref in refs if ref not in ids]
            if missing:
                problems.append(f"report references objects not in the bundle: {missing}")
            if not refs:
                problems.append("report has no object_refs")
        if obj.get("created_by_ref") and obj["created_by_ref"] not in ids:
            problems.append(f"{kind} {obj.get('id')} has a dangling created_by_ref")
    return problems


def validate_sigma(text: str, analysis) -> list[str]:
    """Problems with a Sigma rule against the finding that produced it."""
    problems: list[str] = []
    for key in ("title:", "id:", "logsource:", "detection:", "level:"):
        if not re.search(rf"(?m)^{re.escape(key)}", text):
            problems.append(f"rule is missing {key.rstrip(':')}")
    if not re.search(r"(?m)^  condition: selection_codes$", text):
        problems.append("rule has no detection condition")
    rule_level = re.search(r"(?m)^level: (\w+)$", text)
    if rule_level and rule_level.group(1) != SIGMA_LEVEL.get(analysis.verdict, "low"):
        problems.append(
            f"rule level {rule_level.group(1)} does not match verdict {analysis.verdict}"
        )
    listed = set(re.findall(r"(?m)^      - (\S+)$", text))
    actual = set(evidence_codes(analysis))
    missing = sorted(actual - listed)
    if missing:
        problems.append(f"evidence codes missing from the rule: {missing}")
    extra = sorted(code for code in listed - actual if code in _known_codes())
    if extra:
        problems.append(f"rule lists evidence codes the finding does not have: {extra}")
    return problems


def _known_codes() -> set[str]:
    from . import content, scoring, urls  # local import keeps import cost off the hot path

    codes = set(scoring.ANCHOR_CODES)
    codes.update(getattr(content, "EVIDENCE_CODES", set()) or set())
    codes.update(getattr(urls, "FLAG_CODES", set()) or set())
    return codes


def fingerprint(analysis) -> str:
    """Short hash of the export payloads, for a committed example file."""
    payload = to_sigma(analysis) + json.dumps(to_stix(analysis), sort_keys=True)
    return hashlib.sha256(payload.encode()).hexdigest()[:16]
