"""URL-rule regressions found by the external OpenPhish check.

Each case is a real URL from that run (or the ham side of it), kept here so the
behaviour cannot silently regress: the free-hosting suffix match, brand-in-path
surviving a brand token in the host, and credential wording in a subdomain
label, without firing on ordinary hostnames.
"""

from __future__ import annotations

import pytest

from phishscope.urls import URLRecord, analyze_url

HIGH_RISK = 10


def _flags(url: str) -> set[str]:
    record = URLRecord(raw=url, source="test")
    analyze_url(record)
    return set(record.flags)


def _score(url: str) -> int:
    record = URLRecord(raw=url, source="test")
    analyze_url(record)
    return record.score


@pytest.mark.parametrize("url,host", [
    ("https://verification-resource-center.vercel.app/", "vercel.app"),
    ("https://54830012-h1dtystnf-6639540672-vzk4a1z.pages.dev/", "pages.dev"),
    ("https://checkpoins-1.arliekhalid81l924uad1.workers.dev/", "workers.dev"),
    ("https://shuttler.s3-website.it-mil.scw.cloud/", "scw.cloud"),
    ("https://abc123.deno.dev/login", "deno.dev"),
])
def test_free_hosting_tenants_are_flagged_by_suffix(url: str, host: str) -> None:
    assert "free_host" in _flags(url), host


def test_brand_in_path_fires_when_the_host_carries_a_brand_token() -> None:
    # <user>.github.io puts "github" in the host, which used to suppress the
    # path check for /docusign/ completely.
    assert "brand_in_path" in _flags("https://nivethan12.github.io/docusign/")


def test_credential_wording_in_a_subdomain_label() -> None:
    assert "credential_host" in _flags("https://verification-team-center.vercel.app/")


@pytest.mark.parametrize("url", [
    "https://techupdate.zdnet.com/techupdate/i/bg_232850.gif",
    "https://updates.lockergnome.com/",
    "https://www.bbc.co.uk/news/technology",
])
def test_ordinary_subdomains_do_not_look_like_lures(url: str) -> None:
    assert "credential_host" not in _flags(url)


def test_a_legitimate_platform_link_alone_does_not_reach_the_cutoff() -> None:
    # A project page on a free host: one flag, below the high-risk line.
    assert _score("https://example-project.github.io/docs/") < HIGH_RISK


def test_known_false_positive_shape_is_pinned() -> None:
    """A personal page whose account name carries a year is flagged.

    Free hosting (7) plus a long digit run in the label (4) reaches 11. It is a
    real false positive of the free-hosting rule and it is pinned here so the
    cost stays visible instead of being tuned away quietly.
    """
    assert _score("https://samrudh2006.github.io/soc-suite/") >= HIGH_RISK


# A brand inside a longer word is not a brand mention. Both URLs are real: the
# Red Hat sales page and the Hotmail theme GIF were two of the six hard_ham
# false positives, and each carried a brand only as a substring - "chase" in
# "purchase", "gmail" across "img"+"mail" in "mlstar.gif".
@pytest.mark.parametrize("url", [
    "http://rhn.redhat.com/network/sales/purchase.pxt",
    "http://sc.communities.msn.com/themes/pby/img/mail/mlstar.gif",
])
def test_a_brand_inside_a_longer_word_is_not_a_brand_in_path(url: str) -> None:
    assert "brand_in_path" not in _flags(url)


@pytest.mark.parametrize("url", [
    "http://evil.example/pay-pal/login",
    "http://evil.example/pay_pal/login",
    "http://evil.example/pay pal/login",
    "http://evil.example/paypal/login",
])
def test_a_brand_split_by_a_separator_is_still_a_brand_in_path(url: str) -> None:
    assert "brand_in_path" in _flags(url)
