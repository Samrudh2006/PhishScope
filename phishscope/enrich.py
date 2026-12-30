"""Turn a flagged host into something an analyst can act on.

A URL flag says a link looks wrong. It does not say whether the domain was
registered nine days ago by a privacy proxy, whether it has ever had a
certificate, or whether its mail is handled by a free provider. Those are the
questions that decide what an analyst does next, and they come from outside this
repository, so every answer is recorded with the source URL and the time it was
fetched.

Sources, all free and keyless:

* **RDAP** (``rdap.org``, which redirects to the registry's own RDAP server) -
  registration and expiry events, registrar, status.
* **Certificate transparency** (``crt.sh``) - certificate count, earliest and
  latest ``not_before``, issuers. This one is best effort: crt.sh is slow and
  sometimes refuses, and a refusal is recorded as such rather than retried into
  a timeout.
* **DNS** - A, NS, MX and TXT through the repository's own stdlib resolver.

Nothing here decides a verdict. It is context attached to a finding, and the
JSON says which source produced which fact and when, so a stale answer can be
told apart from a live one.
"""

from __future__ import annotations

import ipaddress
import json
import os
import socket
import time
import urllib.error
import urllib.parse
import urllib.request

from . import dnsq, intel

USER_AGENT = "PhishScope/1.0 (+https://samrudh2006.github.io/PhishScope/)"
DEFAULT_TTL_HOURS = 24
FETCH_TIMEOUT = 12


def _now() -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


from .params import EXTRACTION

MAX_REDIRECTS = EXTRACTION["max_redirects"]


class FetchRefused(Exception):
    """A fetch this tool will not make, said out loud instead of followed.

    The redirect targets here are chosen by a third party: rdap.org exists to send a
    client to the registry's own server, so a redirect is required and its destination
    is not ours to trust. Each hop is checked by the address it resolves to, not by its
    name, and recorded, because a source that answered from somewhere else is a
    different source.
    """


def _refuse_private(host) -> None:
    if not host:
        raise FetchRefused("a redirect with no host")
    try:
        addresses = {info[4][0] for info in socket.getaddrinfo(host, None)}
    except OSError as error:
        raise FetchRefused("could not resolve %s: %s" % (host, error))
    for address in addresses:
        try:
            ip = ipaddress.ip_address(address)
        except ValueError:
            raise FetchRefused("%s resolved to something that is not an address: %r" % (host, address))
        if ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_reserved or ip.is_multicast:
            raise FetchRefused("%s resolves to %s, which is not a public address" % (host, address))


class _CheckedRedirect(urllib.request.HTTPRedirectHandler):
    max_redirections = MAX_REDIRECTS

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        parsed = urllib.parse.urlsplit(newurl)
        if parsed.scheme != "https":
            raise FetchRefused("a redirect to %s, which is not https" % newurl)
        _refuse_private(parsed.hostname)
        return super().redirect_request(req, fp, code, msg, headers, newurl)


OPENER = urllib.request.build_opener(_CheckedRedirect)


def _get_json(url: str, timeout: float = FETCH_TIMEOUT):
    """The payload and the URL that actually answered, which may not be the one asked."""
    parsed = urllib.parse.urlsplit(url)
    if parsed.scheme != "https":
        raise FetchRefused("a request to %s, which is not https" % url)
    request = urllib.request.Request(url, headers={"User-Agent": USER_AGENT, "Accept": "application/json"})
    with OPENER.open(request, timeout=timeout) as response:
        return json.loads(response.read().decode("utf-8", "replace")), response.geturl()


def _days_since(value: str | None) -> int | None:
    if not value:
        return None
    for fmt in ("%Y-%m-%dT%H:%M:%SZ", "%Y-%m-%dT%H:%M:%S%z", "%Y-%m-%d"):
        try:
            stamp = time.mktime(time.strptime(value[: len("2026-01-01T00:00:00")], "%Y-%m-%dT%H:%M:%S"))
            return max(0, int((time.time() - stamp) / 86400))
        except ValueError:
            continue
    return None


def parse_rdap(payload: dict) -> dict:
    """The parts of an RDAP domain object worth keeping."""
    events = {row.get("eventAction"): row.get("eventDate") for row in payload.get("events", []) or []}
    registrar = ""
    for entity in payload.get("entities", []) or []:
        roles = entity.get("roles") or []
        if "registrar" in roles:
            vcard = entity.get("vcardArray") or []
            if len(vcard) > 1:
                for item in vcard[1]:
                    if isinstance(item, list) and item and item[0] == "fn":
                        registrar = str(item[3])
                        break
            if not registrar and entity.get("handle"):
                registrar = str(entity["handle"])
            break
    created = events.get("registration")
    return {
        "object": payload.get("ldhName") or payload.get("unicodeName") or "",
        "registrar": registrar,
        "registered": created,
        "expires": events.get("expiration"),
        "last_changed": events.get("last changed"),
        "age_days": _days_since(created),
        "statuses": payload.get("status") or [],
        "nameservers": [
            (row.get("ldhName") or "").lower() for row in payload.get("nameservers", []) or []
        ],
    }


def parse_crt(payload: list) -> dict:
    """Certificate transparency rows, reduced to the facts that matter."""
    if not isinstance(payload, list) or not payload:
        return {"certificates": 0}
    dates = sorted(row.get("not_before", "") for row in payload if row.get("not_before"))
    issuers: dict[str, int] = {}
    names: set[str] = set()
    for row in payload:
        issuer = (row.get("issuer_name") or "").split(",")
        label = next((part.split("=", 1)[1] for part in issuer if part.strip().startswith("O=")), "")
        label = label.strip() or (row.get("issuer_name") or "")[:60]
        issuers[label] = issuers.get(label, 0) + 1
        for name in (row.get("name_value") or "").splitlines():
            if name.strip():
                names.add(name.strip().lower())
    return {
        "certificates": len(payload),
        "earliest": dates[0] if dates else None,
        "latest": dates[-1] if dates else None,
        "issuers": dict(sorted(issuers.items(), key=lambda kv: -kv[1])[:3]),
        "name_count": len(names),
    }


def lookup_dns(domain: str) -> dict:
    rows: dict[str, list] = {}
    for qtype in ("A", "NS", "MX", "TXT"):
        try:
            answer = dnsq.query(domain, qtype, timeout=3.0)
        except OSError:
            answer = None
        rows[qtype.lower()] = answer or []
    return rows


def enrich_domain(domain: str, fetch=_get_json, dns=lookup_dns, timeout: float = FETCH_TIMEOUT) -> dict:
    """Everything free we can say about one domain, with sources and times."""
    domain = (domain or "").strip().lower()
    record = {"domain": domain, "fetched_at": _now(), "sources": {}}

    rdap_url = f"https://rdap.org/domain/{urllib.parse.quote(domain)}"
    try:
        payload, answered = fetch(rdap_url, timeout)
        record["sources"]["rdap"] = {"url": rdap_url, "final_url": answered, "status": "ok",
                                     **parse_rdap(payload)}
    except (urllib.error.URLError, urllib.error.HTTPError, TimeoutError, OSError, ValueError,
            FetchRefused) as error:
        record["sources"]["rdap"] = {"url": rdap_url, "status": f"unavailable: {type(error).__name__}"}

    crt_url = f"https://crt.sh/?q=%25.{urllib.parse.quote(domain)}&output=json"
    try:
        payload, answered = fetch(crt_url, timeout)
        record["sources"]["certificates"] = {"url": crt_url, "final_url": answered, "status": "ok",
                                             **parse_crt(payload)}
    except (urllib.error.URLError, urllib.error.HTTPError, TimeoutError, OSError, ValueError,
            FetchRefused) as error:
        record["sources"]["certificates"] = {"url": crt_url, "status": f"unavailable: {type(error).__name__}"}

    try:
        record["sources"]["dns"] = {"status": "ok", **dns(domain)}
    except OSError as error:
        record["sources"]["dns"] = {"status": f"unavailable: {type(error).__name__}"}

    record["summary"] = _summary(record)
    return record


def _summary(record: dict) -> dict:
    rdap = record["sources"].get("rdap", {})
    certs = record["sources"].get("certificates", {})
    dns = record["sources"].get("dns", {})
    flags = []
    age = rdap.get("age_days")
    if isinstance(age, int) and age <= 30:
        flags.append(f"domain registered {age} days ago")
    if certs.get("status") == "ok" and certs.get("certificates") == 0:
        flags.append("no certificate ever issued")
    if rdap.get("status") == "ok" and not rdap.get("nameservers"):
        flags.append("no nameservers published in RDAP")
    if dns.get("mx"):
        flags.append(f"mail handled by {', '.join(dns['mx'][:2])}")
    if dns.get("a"):
        flags.append(f"resolves to {', '.join(dns['a'][:3])}")
    return {
        "flags": flags,
        "registered": rdap.get("registered"),
        "age_days": age,
        "registrar": rdap.get("registrar", ""),
        "certificates": certs.get("certificates"),
        "sources_ok": [name for name, row in record["sources"].items() if row.get("status") == "ok"],
        "sources_unavailable": [name for name, row in record["sources"].items()
                                if str(row.get("status", "")).startswith("unavailable")],
    }


def flagged_domains(analysis, limit: int = 5) -> list[str]:
    """Registrable domains of the links that actually carried risk."""
    seen: list[str] = []
    for url in getattr(analysis, "urls", []) or []:
        if url.score <= 0:
            continue
        domain = url.registrable or intel.registrable_domain(url.host)
        if domain and domain not in seen:
            seen.append(domain)
        if len(seen) >= limit:
            break
    return seen


class Cache:
    """A TTL cache on disk, so a queue does not re-ask the registries per mail."""

    def __init__(self, path: str | None = None, ttl_hours: int = DEFAULT_TTL_HOURS):
        self.path = path
        self.ttl = ttl_hours * 3600
        self.rows: dict[str, dict] = {}
        if path and os.path.exists(path):
            try:
                with open(path, "r", encoding="utf-8") as fh:
                    self.rows = json.load(fh)
            except (OSError, json.JSONDecodeError):
                self.rows = {}

    def get(self, domain: str) -> dict | None:
        row = self.rows.get(domain)
        if not row:
            return None
        try:
            stamp = time.mktime(time.strptime(row["fetched_at"], "%Y-%m-%dT%H:%M:%SZ")) - time.timezone
        except (KeyError, ValueError):
            return None
        return row if time.time() - stamp < self.ttl else None

    def put(self, domain: str, record: dict) -> None:
        self.rows[domain] = record

    def save(self) -> None:
        if not self.path:
            return
        tmp = f"{self.path}.tmp"
        os.makedirs(os.path.dirname(os.path.abspath(self.path)) or ".", exist_ok=True)
        with open(tmp, "w", encoding="utf-8") as fh:
            json.dump(self.rows, fh, indent=2, sort_keys=True)
        os.replace(tmp, self.path)


def enrich_analysis(analysis, cache: Cache | None = None, offline: bool = False,
                    fetch=_get_json, dns=lookup_dns, limit: int = 5) -> dict:
    """Enrichment for every domain behind a flagged link in one finding."""
    cache = cache or Cache()
    rows = []
    for domain in flagged_domains(analysis, limit=limit):
        cached = cache.get(domain)
        if cached:
            rows.append({**cached, "cached": True})
            continue
        if offline:
            rows.append({"domain": domain, "status": "not cached", "cached": False})
            continue
        record = enrich_domain(domain, fetch=fetch, dns=dns)
        cache.put(domain, record)
        rows.append({**record, "cached": False})
    return {
        "fetched_at": _now(),
        "offline": offline,
        "domains": rows,
        "counts": {
            "domains": len(rows),
            "with_registration_age": sum(1 for row in rows if row.get("summary", {}).get("age_days") is not None),
            "sources_unavailable": sum(len(row.get("summary", {}).get("sources_unavailable", [])) for row in rows),
        },
    }
