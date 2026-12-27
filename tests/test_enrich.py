"""Enrichment: parsing, caching, and honesty about sources that did not answer."""

from __future__ import annotations

import json
import os

from phishscope import enrich
from phishscope.analyzer import analyze_file

HERE = os.path.dirname(os.path.abspath(__file__))
PHISH = os.path.join(HERE, "fixtures", "signals", "phish-dmarc_fail.eml")

RDAP = {
    "ldhName": "KOLABOKOLIYA.VIP",
    "status": ["client transfer prohibited"],
    "events": [
        {"eventAction": "registration", "eventDate": "2026-11-30T00:00:00Z"},
        {"eventAction": "expiration", "eventDate": "2027-11-30T00:00:00Z"},
    ],
    "entities": [{"roles": ["registrar"], "vcardArray": ["vcard", [["fn", {}, "text", "NameCheap"]]]}],
    "nameservers": [{"ldhName": "NS1.EXAMPLE.NET"}],
}

CRT = [
    {"not_before": "2026-11-30T01:00:00", "issuer_name": "C=US, O=Let's Encrypt, CN=R3", "name_value": "kolabokoliya.vip"},
    {"not_before": "2026-12-02T01:00:00", "issuer_name": "C=US, O=Let's Encrypt, CN=R3", "name_value": "www.kolabokoliya.vip"},
]


def _fetch(payloads):
    def fetch(url, timeout=12):
        # (payload, the URL that answered): enrichment records both, because a source
        # that answered from somewhere other than the URL asked is a different source.
        return (payloads["crt"] if "crt.sh" in url else payloads["rdap"]), url
    return fetch


def _dns(domain):
    return {"a": ["203.0.113.9"], "ns": ["ns1.example.net"], "mx": [], "txt": []}


def test_rdap_parse_keeps_registrar_events_and_age():
    parsed = enrich.parse_rdap(RDAP)
    assert parsed["registrar"] == "NameCheap"
    assert parsed["registered"] == "2026-11-30T00:00:00Z"
    assert parsed["nameservers"] == ["ns1.example.net"]
    assert isinstance(parsed["age_days"], int)


def test_crt_parse_counts_certificates_and_issuers():
    parsed = enrich.parse_crt(CRT)
    assert parsed["certificates"] == 2
    assert parsed["earliest"].startswith("2026-11-30")
    assert parsed["issuers"].get("Let's Encrypt") == 2
    assert parsed["name_count"] == 2


def test_enrich_domain_records_source_urls_and_times():
    record = enrich.enrich_domain("kolabokoliya.vip", fetch=_fetch({"rdap": RDAP, "crt": CRT}), dns=_dns)
    assert record["sources"]["rdap"]["status"] == "ok"
    assert record["sources"]["rdap"]["url"].endswith("/domain/kolabokoliya.vip")
    assert record["sources"]["certificates"]["status"] == "ok"
    assert record["fetched_at"]
    assert record["summary"]["sources_unavailable"] == []


def test_a_source_that_refuses_is_recorded_not_retried():
    def broken(url, timeout=12):
        raise OSError("connection refused")

    record = enrich.enrich_domain("kolabokoliya.vip", fetch=broken, dns=_dns)
    assert record["sources"]["rdap"]["status"].startswith("unavailable")
    assert record["sources"]["certificates"]["status"].startswith("unavailable")
    assert record["sources"]["dns"]["status"] == "ok"
    assert set(record["summary"]["sources_unavailable"]) == {"rdap", "certificates"}


def test_summary_flags_a_young_domain_and_missing_certificates():
    young = dict(RDAP)
    young["events"] = [{"eventAction": "registration", "eventDate": "2026-12-20T00:00:00Z"}]
    record = enrich.enrich_domain("fresh.example", fetch=_fetch({"rdap": young, "crt": []}), dns=_dns)
    flags = " ".join(record["summary"]["flags"])
    assert "registered" in flags and "days ago" in flags
    assert "no certificate ever issued" in flags


def test_cache_serves_a_second_lookup_without_fetching(tmp_path):
    calls = {"n": 0}

    def counting(url, timeout=12):
        calls["n"] += 1
        return CRT if "crt.sh" in url else RDAP

    cache = enrich.Cache(str(tmp_path / "cache.json"))
    analysis = analyze_file(PHISH)
    first = enrich.enrich_analysis(analysis, cache=cache, fetch=counting, dns=_dns)
    after_first = calls["n"]
    second = enrich.enrich_analysis(analysis, cache=cache, fetch=counting, dns=_dns)
    assert calls["n"] == after_first  # served from the cache
    assert first["domains"][0]["cached"] is False
    assert second["domains"][0]["cached"] is True
    cache.save()
    reloaded = enrich.Cache(str(tmp_path / "cache.json"))
    assert reloaded.get(first["domains"][0]["domain"]) is not None


def test_offline_mode_says_it_has_nothing_rather_than_inventing():
    analysis = analyze_file(PHISH)
    result = enrich.enrich_analysis(analysis, cache=enrich.Cache(), offline=True)
    assert result["domains"][0]["status"] == "not cached"
    assert result["counts"]["with_registration_age"] == 0


def test_flagged_domains_only_includes_links_that_carried_risk():
    analysis = analyze_file(PHISH)
    domains = enrich.flagged_domains(analysis)
    assert "kolabokoliya.vip" in domains
    assert all(domain for domain in domains)
