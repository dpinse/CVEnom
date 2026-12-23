"""Cisco, Fortinet, Palo Alto and Have I Been Pwned collectors, on trimmed real records."""

import asyncio
from datetime import UTC, datetime

import pytest

from cvenom.collectors import vendor_advisories as va
from cvenom.collectors.advisories import package_version
from cvenom.collectors.hibp import HibpCollector


def rss(*items):
    return (
        '<?xml version="1.0"?><rss xmlns:csaf="https://fortiguard.fortinet.com/rss/ns/csaf" version="2.0"><channel>'
        + "".join(items) + "</channel></rss>"
    ).encode()


def test_cisco_takes_ids_from_the_text_and_drops_tracking():
    r = va.CiscoAdvisoryCollector().normalize(rss(
        "<item><title>Cisco X Vulnerability</title><link>https://sec.cloudapps.cisco.com/a/cisco-sa-x?vs_f=1%26vs_k=1</link>"
        "<description>&lt;p&gt;Bug.&lt;/p&gt; CVE-2026-1234</description><pubDate>Mon, 21 Dec 2026 10:00:00 GMT</pubDate></item>"
    ))
    [s] = r.stories
    assert (s.url, s.cve_ids, s.source) == ("https://sec.cloudapps.cisco.com/a/cisco-sa-x", ["CVE-2026-1234"], "Cisco PSIRT")
    assert [(c.cve_id, c.vendor_keys, c.affected_versions) for c in r.cves] == [("CVE-2026-1234", ["cisco"], None)]


@pytest.mark.parametrize("text,want", [
    ("FortiWeb >=8.0.2|<=8.0.5", ("FortiWeb", "8.0.2", None, "8.0.5")),
    ("FortiAnalyzer Cloud >=7.6.0|<7.6.9", ("FortiAnalyzer Cloud", "7.6.0", "7.6.9", None)),
    ("FortiWeb 7.2.12", ("FortiWeb", "7.2.12", None, "7.2.12")),
    ("FortiOS 6.4 all versions", ("FortiOS", "6.4", None, "6.4.99999")),
    ("FortiOS", None),
])
def test_fortinet_version(text, want):
    v = va.fortinet_version(text)
    assert (v and (v["product"], v["introduced"], v["fixed"], v["last_affected"])) == want


def test_fortinet_reads_each_new_advisory_once_and_retries_a_failed_one(monkeypatch):
    def item(n):
        return (f"<item><title>T{n}</title><link>https://fortiguard.fortinet.com/psirt/FG-IR-26-{n}</link>"
                f"<description>d</description><pubDate>Wed, 09 Dec 2026 00:00:00 -0700</pubDate>"
                f"<csaf:link>{va.CSAF_PREFIX}{n}.json</csaf:link></item>")

    evil = item(3).replace(va.CSAF_PREFIX, "https://169.254.169.254/")
    asked, broken = [], {"2"}

    async def feed(*a, **k):
        return 200, rss(item(1), item(2), evil), {"etag": "e"}

    async def csaf(url, **k):
        n = url.removeprefix(va.CSAF_PREFIX).removesuffix(".json")
        asked.append(n)
        if n in broken:
            raise va.httpx.ConnectError("x")
        return {"vulnerabilities": [{"cve": f"CVE-2026-100{n}",
                                     "product_status": {"known_affected": ["FortiOS >=7.4.0|<=7.4.4"]}}]}

    monkeypatch.setattr("cvenom.collectors.news.http_get_conditional", feed)
    monkeypatch.setattr(va, "http_get_json", csaf)
    c = va.FortinetAdvisoryCollector()
    r = asyncio.run(c.run())
    assert c.last_error is None and sorted(asked) == ["1", "2"]
    assert [(s.url[-1], s.cve_ids) for s in r.stories] == [("1", ["CVE-2026-1001"])]
    assert r.cves[0].vendor_keys[:2] == ["fortinet", "fortinet:fortios"]
    assert "etag" not in c.state  # or a 304 would hide the failed one for good
    asked.clear()
    broken.clear()
    c = va.FortinetAdvisoryCollector(state=c.state)
    assert [s.url[-1] for s in asyncio.run(c.run()).stories] == ["2"] and asked == ["2"] and c.state["etag"] == "e"


def test_palo_alto_hotfix_trains():
    got = va.palo_alto_versions("PAN-OS 12.1", "< 12.1.4-h16, < 12.1.7-h16, < 12.1.11-h1")
    assert [(v["introduced"], v["fixed"]) for v in got] == [
        ("12.1", "12.1.4-h16"), ("12.1.5", "12.1.7-h16"), ("12.1.8", "12.1.11-h1")]
    assert va.palo_alto_versions("Cloud NGFW", "None") == va.palo_alto_versions("Prisma Access 10.2", "None") == []


def test_palo_alto_record_and_bad_id():
    adv = {"ID": "CVE-2026-0343", "title": "PAN-OS: RCE", "date": "2026-12-09T22:20:00.000Z", "baseSeverity": "HIGH",
           "version": ["Cloud NGFW", "PAN-OS 12.2"], "affected": ["None", "< 12.2.4-h5"], "problem": [{"value": "a <b> x"}]}
    r = va.PaloAltoAdvisoryCollector().normalize([adv, {**adv, "ID": "../../x"}])
    assert [s.url for s in r.stories] == ["https://security.paloaltonetworks.com/CVE-2026-0343"]
    assert "paloaltonetworks:pan os" in r.cves[0].vendor_keys


def test_github_ranges():
    def go(rng):
        v = package_version({"ecosystem": "npm", "name": "lodash", "vulnerable": rng})
        return v and (v["introduced"], v["fixed"], v["last_affected"])

    assert go(">= 1.0, < 1.2.3") == ("1.0", "1.2.3", None)
    assert go("<= 4.17.20") == (None, None, "4.17.20")
    assert go("= 2.0.1") == ("2.0.1", None, "2.0.1")
    assert go(None) is None


def test_hibp_new_breaches_only():
    b = {"Name": "Nestle", "Title": "Nestlé", "Domain": "nestle.com", "BreachDate": "2026-12-07",
         "AddedDate": "2026-12-20T07:18:08Z", "PwnCount": 1048287, "Description": "In <a href='x'>December</a>",
         "DataClasses": ["Names"], "IsVerified": True}
    raw = [b, {**b, "AddedDate": "2020-01-01T00:00:00Z"}, {**b, "IsSpamList": True}, {"Name": "broken"}]
    [s] = HibpCollector(since=datetime(2026, 12, 1, tzinfo=UTC)).normalize(raw).stories
    assert (s.title, s.summary) == ("Nestlé data breach: 1,048,287 accounts", "In December")
    assert s.details["data"] == ["Names"] and s.url == "https://haveibeenpwned.com/Breach/Nestle"
    assert len(HibpCollector().normalize(raw).stories) == 2  # the first run takes the catalogue
