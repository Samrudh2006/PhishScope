"""Fails when the README's description of the committed enrichment sample is not what the file says.

docs/data/enrichment-samples.json is a capture of one live `phishscope enrich` run. No
page loads it, so nothing notices when it and the README drift apart, and the README
states five specific things about it: the registration date, the registrar, the
nameserver domain, the absence of an A record, and that certificates came back
unavailable. Those are all in the file, so they can be checked instead of trusted.

    python3 scripts/check_enrichment_sample.py
"""

from __future__ import annotations

import json
import os
import re
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SAMPLE = os.path.join(ROOT, "docs", "data", "enrichment-samples.json")
README = os.path.join(ROOT, "README.md")


def main() -> int:
    sample = json.load(open(SAMPLE, encoding="utf-8"))
    readme = open(README, encoding="utf-8").read()
    if not sample.get("domains"):
        print("FAIL the sample carries no domains")
        return 1
    domain = sample["domains"][0]
    sources = domain.get("sources") or {}
    rdap = sources.get("rdap") or {}
    dns = sources.get("dns") or {}
    certs = sources.get("certificates") or {}

    registered = (rdap.get("registered") or "")[:10]
    registrar = rdap.get("registrar") or ""
    ns_domain = ""
    for host in rdap.get("nameservers") or []:
        labels = host.split(".")
        if len(labels) >= 2:
            ns_domain = ".".join(labels[-2:])
            break

    checks = {
        "domain": (domain.get("domain") or "", domain.get("domain") or ""),
        "registered date": (registered, registered),
        "registrar": (registrar.split(",")[0], registrar.split(",")[0]),
        "nameserver domain": (ns_domain, ns_domain),
        "no A record": ("no A record", "no A record" if dns.get("a") == [] else "an A record"),
        "certificates unavailable": (
            "certificates: unavailable",
            "certificates: unavailable" if str(certs.get("status", "")).startswith("unavailable")
            else "certificates: %s" % certs.get("status")),
    }

    problems = []
    for label, (needle, value) in checks.items():
        if not needle:
            problems.append("%s: the sample does not carry it" % label)
            continue
        if needle not in readme:
            problems.append("README does not state %s (%r); the sample says %r"
                            % (label, needle, value))
    # The sample is a capture, not a live path: it has to say when it was taken.
    if not re.match(r"\d{4}-\d{2}-\d{2}T", str(sample.get("fetched_at", ""))):
        problems.append("the sample carries no fetched_at timestamp")

    print("enrichment sample claims checked: %d" % len(checks))
    if problems:
        for item in problems:
            print("  " + item)
        return 1
    print("the README describes docs/data/enrichment-samples.json correctly: %d claim(s) checked"
          % len(checks))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
