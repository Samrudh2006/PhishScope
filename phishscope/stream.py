"""Stateful triage for a live queue.

The batch path answers one question about one message: is this phishing? A
queue needs three things the batch path deliberately does not have, because
each of them makes a single verdict depend on what came before it.

* **Memory of the sender.** A domain that has sent forty messages this week and
  never been flagged is a different proposition from a domain nobody has ever
  seen. The batch engine cannot tell those apart, so it scores both the same.
* **An analyst's decision that keeps working.** Marking one message benign used
  to end at that message. Marking the *domain* benign has to suppress the next
  one too, or the analyst re-marks the same campaign all day.
* **More than one feed.** Reported mail, a gateway copy and a URL feed all
  belong in one queue, and the queue has to say which feed a finding came from.

Every number this module adds is a stated policy, not a fitted parameter, and
``scripts/measure_stream.py`` measures what they do to precision and recall on
a committed stream of real messages. The state is bounded: at most
``max_domains`` and ``max_senders`` profiles are kept, least-recently-seen
first out, so a long run cannot grow without limit. ``peak_rss_mb`` in the
measurement output is what that bound is checked against.
"""

from __future__ import annotations

import json
import os
import time
from collections import OrderedDict
from dataclasses import dataclass, field

from . import intel, scoring, urls as urls_mod
from .analyzer import Analysis, analyze_bytes

STATE_VERSION = 1

# --- policy, not fitted -------------------------------------------------
# A From domain never seen in this stream is worth a small nudge: first contact
# is the moment a lookalike domain is most likely to be doing its work. The
# nudge is deliberately smaller than the weakest real auth signal (SPF fail is
# 9 points) so novelty can never on its own carry a message into the malicious
# band.
DOMAIN_NOVEL_BONUS = 6
SENDER_NOVEL_BONUS = 2
# A domain with a clean history is worth a small relief, and only after enough
# messages that the history means something.
TRUST_MIN_MESSAGES = 5
TRUST_RELIEF = 8
# The adjustment is bounded so streaming state can never swing a verdict far
# from what the message itself supports.
from .params import EXTRACTION

MAX_ADJUSTMENT = EXTRACTION["max_adjustment"]

# URL-feed band policy. A URL-only finding has no header evidence behind it, so
# these boundaries are set well above the single-flag weight and documented in
# DECISIONS.md (PS-26) rather than fitted: one weak flag is not a finding.
URL_BAND_MALICIOUS = 20
URL_BAND_SUSPICIOUS = 8

# A domain-level benign mark must not hide a message that carries its own
# evidence of a false identity. Measured on 10,605 real messages: marking a
# domain benign after one of its messages turned out to be ham suppressed 3,062
# later messages, 961 of them phishing, because a domain can send ordinary mail
# and then be compromised, or carry both a newsletter and a credential phish.
# These codes are the ones that survive a domain mark.
SUPPRESSION_FLOOR_CODES = {
    "spf_fail", "spf_softfail", "dkim_fail", "dmarc_fail", "compauth_fail",
    "credential_request", "password_form", "brand_lookalike_host", "typosquat",
    "display_name_brand_spoof", "reply_to_mismatch", "return_path_mismatch",
}

DEFAULT_MAX_DOMAINS = EXTRACTION["max_domains"]
DEFAULT_MAX_SENDERS = EXTRACTION["max_senders"]


def _now() -> float:
    return time.time()


def _iso(ts: float) -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(ts))


@dataclass
class Profile:
    """What the stream has seen of one domain or one sender address."""

    key: str
    messages: int = 0
    flagged: int = 0
    suppressed: int = 0
    first_seen: float = 0.0
    last_seen: float = 0.0
    sensors: list[str] = field(default_factory=list)

    def to_dict(self) -> dict:
        return {
            "key": self.key,
            "messages": self.messages,
            "flagged": self.flagged,
            "suppressed": self.suppressed,
            "first_seen": _iso(self.first_seen),
            "last_seen": _iso(self.last_seen),
            "sensors": list(self.sensors),
        }

    @classmethod
    def from_dict(cls, row: dict) -> "Profile":
        return cls(
            key=row["key"],
            messages=int(row.get("messages", 0)),
            flagged=int(row.get("flagged", 0)),
            suppressed=int(row.get("suppressed", 0)),
            first_seen=_parse_iso(row.get("first_seen")),
            last_seen=_parse_iso(row.get("last_seen")),
            sensors=list(row.get("sensors", [])),
        )


def _parse_iso(value: str | None) -> float:
    if not value:
        return 0.0
    try:
        return time.mktime(time.strptime(value, "%Y-%m-%dT%H:%M:%SZ")) - time.timezone
    except ValueError:
        return 0.0


class _Bounded(OrderedDict):
    """Insertion-ordered map that drops the least-recently-seen key."""

    def __init__(self, limit: int):
        super().__init__()
        self.limit = limit

    def touch(self, key: str, value) -> None:
        super().__setitem__(key, value)
        self.move_to_end(key)
        while len(self) > self.limit:
            self.popitem(last=False)


@dataclass
class Baseline:
    """What the stream knew about this message before it was scored."""

    from_domain: str = ""
    from_address: str = ""
    domain_messages_seen: int = 0
    sender_messages_seen: int = 0
    domain_flagged: int = 0
    domain_first_seen: str = ""
    suppressed: bool = False
    suppression: dict = field(default_factory=dict)
    adjustment: int = 0
    notes: list[str] = field(default_factory=list)

    def to_dict(self) -> dict:
        return {
            "from_domain": self.from_domain,
            "from_address": self.from_address,
            "domain_messages_seen": self.domain_messages_seen,
            "sender_messages_seen": self.sender_messages_seen,
            "domain_flagged": self.domain_flagged,
            "domain_first_seen": self.domain_first_seen,
            "suppressed": self.suppressed,
            "suppression": self.suppression,
            "adjustment": self.adjustment,
            "notes": self.notes,
        }


@dataclass
class StreamVerdict:
    """A batch verdict plus what the stream added to it."""

    static_score: int
    score: int
    verdict: str
    action: str
    adjustment: int
    suppressed: bool
    baseline: Baseline
    sensor: str
    first_seen: bool = False
    suppression_withheld: bool = False

    def to_dict(self) -> dict:
        return {
            "static_score": self.static_score,
            "score": self.score,
            "verdict": self.verdict,
            "action": self.action,
            "adjustment": self.adjustment,
            "suppressed": self.suppressed,
            "suppression_withheld": self.suppression_withheld,
            "first_seen": self.first_seen,
            "sensor": self.sensor,
            "baseline": self.baseline.to_dict(),
        }


class State:
    """Rolling per-domain and per-sender history, plus analyst suppressions."""

    def __init__(self, max_domains: int = DEFAULT_MAX_DOMAINS,
                 max_senders: int = DEFAULT_MAX_SENDERS):
        self.max_domains = int(max_domains)
        self.max_senders = int(max_senders)
        self.domains: _Bounded = _Bounded(self.max_domains)
        self.senders: _Bounded = _Bounded(self.max_senders)
        self.suppressions: dict[str, dict] = {}
        self.sensors: dict[str, dict] = {}
        self.processed: dict[str, dict] = {}
        self.counters = {"messages": 0, "flagged": 0, "suppressed": 0, "urls": 0}
        self.started = _now()

    # -- history ---------------------------------------------------------
    def profile(self, domain: str) -> Profile | None:
        return self.domains.get(domain)

    def baseline(self, from_domain: str, from_address: str) -> Baseline:
        domain = intel.registrable_domain(from_domain or "")
        sender = (from_address or "").lower()
        base = Baseline(from_domain=domain, from_address=sender)
        profile = self.domains.get(domain) if domain else None
        sender_profile = self.senders.get(sender) if sender else None
        if profile:
            base.domain_messages_seen = profile.messages
            base.domain_flagged = profile.flagged
            base.domain_first_seen = _iso(profile.first_seen)
        if sender_profile:
            base.sender_messages_seen = sender_profile.messages
        if domain and domain in self.suppressions:
            base.suppressed = True
            base.suppression = self.suppressions[domain]

        adjustment = 0
        if profile is None:
            adjustment += DOMAIN_NOVEL_BONUS
            base.notes.append(f"first message seen from {domain or 'an empty domain'}")
        if sender_profile is None and sender:
            adjustment += SENDER_NOVEL_BONUS
            base.notes.append(f"first message seen from {sender}")
        if profile and profile.messages >= TRUST_MIN_MESSAGES and profile.flagged == 0:
            adjustment -= TRUST_RELIEF
            base.notes.append(
                f"{profile.messages} earlier messages from {domain}, none flagged"
            )
        base.adjustment = max(-MAX_ADJUSTMENT, min(MAX_ADJUSTMENT, adjustment))
        return base

    def observe(self, analysis: Analysis, verdict: StreamVerdict, sensor: str,
                when: float | None = None) -> None:
        stamp = when or _now()
        domain = verdict.baseline.from_domain
        sender = verdict.baseline.from_address
        flagged = verdict.verdict in ("malicious", "suspicious")
        for table, key, limit in ((self.domains, domain, self.max_domains),
                                  (self.senders, sender, self.max_senders)):
            if not key:
                continue
            profile = table.get(key)
            if profile is None:
                profile = Profile(key=key, first_seen=stamp)
            profile.messages += 1
            profile.last_seen = stamp
            if flagged:
                profile.flagged += 1
            if verdict.suppressed:
                profile.suppressed += 1
            if sensor and sensor not in profile.sensors:
                profile.sensors.append(sensor)
            table.touch(key, profile)

        stats = self.sensors.setdefault(sensor or "default", {"messages": 0, "flagged": 0, "suppressed": 0})
        stats["messages"] += 1
        if flagged:
            stats["flagged"] += 1
        if verdict.suppressed:
            stats["suppressed"] += 1
        self.counters["messages"] += 1
        if flagged:
            self.counters["flagged"] += 1
        if verdict.suppressed:
            self.counters["suppressed"] += 1

    # -- analyst feedback ------------------------------------------------
    def mark_benign(self, domain: str, reason: str, analyst: str = "", sensor: str = "") -> dict:
        key = intel.registrable_domain(domain or "")
        if not key:
            raise ValueError("a suppression needs a domain")
        if not reason.strip():
            raise ValueError("a suppression needs a reason")
        record = {
            "domain": key,
            "reason": reason.strip(),
            "analyst": analyst,
            "sensor": sensor,
            "at": _iso(_now()),
        }
        self.suppressions[key] = record
        return record

    def unmark(self, domain: str) -> bool:
        key = intel.registrable_domain(domain or "")
        return self.suppressions.pop(key, None) is not None

    # -- file bookkeeping ------------------------------------------------
    def already_processed(self, path: str, size: int, mtime: float) -> bool:
        row = self.processed.get(path)
        return bool(row and row.get("size") == size and abs(row.get("mtime", 0) - mtime) < 1e-6)

    def mark_processed(self, path: str, size: int, mtime: float) -> None:
        self.processed[path] = {"size": size, "mtime": mtime}
        while len(self.processed) > 200_000:
            self.processed.pop(next(iter(self.processed)))

    # -- persistence -----------------------------------------------------
    def to_dict(self) -> dict:
        return {
            "version": STATE_VERSION,
            "started": _iso(self.started),
            "counters": dict(self.counters),
            "sensors": self.sensors,
            "suppressions": self.suppressions,
            "domains": [p.to_dict() for p in self.domains.values()],
            "senders": [p.to_dict() for p in self.senders.values()],
            "processed": self.processed,
            "bounds": {"max_domains": self.max_domains, "max_senders": self.max_senders},
        }

    def save(self, path: str) -> None:
        tmp = f"{path}.tmp"
        os.makedirs(os.path.dirname(os.path.abspath(path)) or ".", exist_ok=True)
        with open(tmp, "w", encoding="utf-8") as fh:
            json.dump(self.to_dict(), fh, separators=(",", ":"))
        os.replace(tmp, path)

    @classmethod
    def load(cls, path: str, max_domains: int = DEFAULT_MAX_DOMAINS,
             max_senders: int = DEFAULT_MAX_SENDERS) -> "State":
        state = cls(max_domains=max_domains, max_senders=max_senders)
        if not os.path.exists(path):
            return state
        with open(path, "r", encoding="utf-8") as fh:
            payload = json.load(fh)
        if payload.get("version") != STATE_VERSION:
            raise ValueError(
                f"state file version {payload.get('version')} is not {STATE_VERSION}"
            )
        for row in payload.get("domains", []):
            profile = Profile.from_dict(row)
            state.domains.touch(profile.key, profile)
        for row in payload.get("senders", []):
            profile = Profile.from_dict(row)
            state.senders.touch(profile.key, profile)
        state.suppressions = dict(payload.get("suppressions", {}))
        state.sensors = dict(payload.get("sensors", {}))
        state.processed = dict(payload.get("processed", {}))
        state.counters = dict(payload.get("counters", state.counters))
        return state

    def stats(self) -> dict:
        return {
            "messages": self.counters["messages"],
            "flagged": self.counters["flagged"],
            "suppressed": self.counters["suppressed"],
            "domains_tracked": len(self.domains),
            "senders_tracked": len(self.senders),
            "suppressions": len(self.suppressions),
            "sensors": self.sensors,
            "bounds": {"max_domains": self.max_domains, "max_senders": self.max_senders},
        }


def apply_baseline(analysis: Analysis, baseline: Baseline,
                   model: dict | None = None) -> StreamVerdict:
    """Fold the stream's history into the batch verdict.

    Suppression is applied last and is never silent: the verdict says it was
    suppressed, keeps the score the message itself earned, and names the mark
    that suppressed it.
    """
    model = model if model is not None else scoring.load_model()
    static = int(analysis.score)
    score = max(0, min(100, static + baseline.adjustment))
    verdict, action = scoring.verdict_for(score, model)
    withheld = False
    if baseline.suppressed:
        mark = baseline.suppression
        codes = {finding.code for finding in analysis.findings}
        anchor = codes & SUPPRESSION_FLOOR_CODES
        malicious_floor = int((model or {}).get("thresholds", {}).get("malicious", 47))
        if anchor and static >= malicious_floor:
            # The mark covers the domain, not this message's own evidence.
            withheld = True
            verdict = "suspicious"
            action = (
                "Suppression withheld: the mark on "
                f"{mark.get('domain', baseline.from_domain)} does not cover "
                f"{', '.join(sorted(anchor))} at score {static}"
            )
        else:
            verdict = "benign"
            action = (
                "Suppressed by analyst mark on "
                f"{mark.get('domain', baseline.from_domain)} ({mark.get('reason', '')})"
            )
            score = min(score, static)
    return StreamVerdict(
        static_score=static,
        score=score,
        verdict=verdict,
        action=action,
        adjustment=baseline.adjustment,
        suppressed=baseline.suppressed and not withheld,
        suppression_withheld=withheld,
        baseline=baseline,
        sensor="",
    )


class Triage:
    """The engine plus stream state, for one message at a time."""

    def __init__(self, state: State | None = None, live_dns: bool = False):
        self.state = state or State()
        self.live_dns = live_dns
        self.model = scoring.load_model()

    def message(self, raw: bytes, sensor: str = "default", source: str = "<stream>",
                when: float | None = None) -> tuple[Analysis, StreamVerdict]:
        analysis = analyze_bytes(raw, source=source, live_dns=self.live_dns)
        baseline = self.state.baseline(analysis.parsed.from_domain,
                                       analysis.parsed.from_address)
        verdict = apply_baseline(analysis, baseline, self.model)
        verdict.sensor = sensor
        verdict.first_seen = baseline.domain_messages_seen == 0
        self.state.observe(analysis, verdict, sensor, when=when)
        return analysis, verdict

    def url(self, url: str, sensor: str = "url-feed", anchor_text: str = "") -> dict:
        """One URL from a URL feed, judged by the URL rules alone.

        A URL has no headers, so the verdict here is a band over the URL's own
        points (see URL_BAND_* and DECISIONS.md PS-26), not a message score.
        """
        record = urls_mod.URLRecord(raw=url.strip(), source="feed", anchor_text=anchor_text)
        urls_mod.analyze_url(record)
        domain = record.registrable or intel.registrable_domain(record.host)
        baseline = self.state.baseline(domain, "")
        points = record.score + (DOMAIN_NOVEL_BONUS if baseline.domain_messages_seen == 0 else 0)
        if baseline.suppressed:
            band = "benign"
        elif points >= URL_BAND_MALICIOUS:
            band = "malicious"
        elif points >= URL_BAND_SUSPICIOUS:
            band = "suspicious"
        else:
            band = "benign"
        row = {
            "url": record.raw,
            "host": record.host,
            "registrable_domain": domain,
            "points": points,
            "url_points": record.score,
            "flags": record.flags,
            "notes": record.notes,
            "band": band,
            "sensor": sensor,
            "suppressed": baseline.suppressed,
            "domain_messages_seen": baseline.domain_messages_seen,
        }
        profile = self.state.domains.get(domain)
        if domain:
            if profile is None:
                profile = Profile(key=domain, first_seen=_now())
            profile.messages += 1
            profile.last_seen = _now()
            if band in ("malicious", "suspicious"):
                profile.flagged += 1
            if sensor not in profile.sensors:
                profile.sensors.append(sensor)
            self.state.domains.touch(domain, profile)
        stats = self.state.sensors.setdefault(sensor, {"messages": 0, "flagged": 0, "suppressed": 0})
        stats["messages"] += 1
        if band in ("malicious", "suspicious"):
            stats["flagged"] += 1
        self.state.counters["urls"] += 1
        return row
