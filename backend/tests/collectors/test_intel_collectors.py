"""Indicator, actor, PoC-in-GitHub and advisory collectors: normalize() on canned payloads."""

import json
from datetime import UTC, datetime

import pytest
from pydantic import ValidationError

from cvenom.collectors.abusech import AbuseChCollector
from cvenom.collectors.advisories import CisaIcsCollector, GithubAdvisoryCollector
from cvenom.collectors.blocklists import MIN_TOR_EXITS, SpamhausDropCollector, TorExitCollector
from cvenom.collectors.malwarebazaar import MalwareBazaarCollector
from cvenom.collectors.misp_actors import MispActorsCollector
from cvenom.collectors.pocgithub import PocInGithubCollector, parse_readme
from cvenom.collectors.urlhaus import UrlhausCollector
from cvenom.schemas import NormalizedIndicator, normalize_indicator_value

T = datetime(2026, 12, 1, tzinfo=UTC)


# --- indicator schema ------------------------------------------------------

@pytest.mark.parametrize("kind,raw,value,host", [
    ("ip", " 8.8.8.8 ", "8.8.8.8", "8.8.8.8"),
    ("ip", "[2001:4860::8888]", "2001:4860::8888", "2001:4860::8888"),
    ("cidr", "1.10.16.5/20", "1.10.16.0/20", None),
    ("domain", "Evil.Example.COM.", "evil.example.com", "evil.example.com"),
    ("url", "http://Bad.Example.com:8080/x", "http://Bad.Example.com:8080/x", "bad.example.com"),
    ("md5", "C237DC8F02A853E9404CA470BCF80689", "c237dc8f02a853e9404ca470bcf80689", None),
])
def test_indicator_values_are_canonical(kind, raw, value, host):
    assert normalize_indicator_value(kind, raw) == (value, host)


@pytest.mark.parametrize("kind,raw", [
    ("ip", "10.0.0.1"), ("ip", "127.0.0.1"), ("ip", "nope"),
    ("cidr", "0.0.0.0/0"), ("cidr", "10.0.0.0/8"),
    ("domain", "localhost"), ("domain", "abc.onion"), ("domain", "*.example.com"),
    ("url", "javascript:alert(1)"), ("url", "http://x.onion/"),
    ("sha256", "abc"), ("md5", "z" * 32),
])
def test_indicator_rejects_bad_values(kind, raw):
    with pytest.raises(ValueError):
        normalize_indicator_value(kind, raw)


def test_domain_check_is_linear_on_hostile_input():
    import time

    from cvenom.schemas import is_domain

    start = time.perf_counter()
    assert not is_domain("0." * 120 + "!")
    assert not is_domain("a" * 5000)
    assert is_domain("xn--80ak6aa92e.com") and is_domain("a-b.example.co")
    assert not is_domain("-a.example.com") and not is_domain("example.123") and not is_domain("example")
    assert time.perf_counter() - start < 0.1


def test_normalized_indicator_bounds_fields():
    i = NormalizedIndicator(
        source="s", type="domain", value="A.example.com", malware="  ", tags=["x"] * 3 + ["y\x00"],
        confidence=150, reference="javascript:x", first_seen=T, last_seen=T,
    )
    assert (i.value, i.host, i.malware, i.tags, i.confidence, i.reference) == (
        "a.example.com", "a.example.com", None, ["x"], None, None
    )
    with pytest.raises(ValidationError):
        NormalizedIndicator(source="s", type="ip", value="192.168.1.1", first_seen=T, last_seen=T)


# --- abuse.ch ----------------------------------------------------------------

def test_threatfox_emits_indicators_for_every_type():
    tf = {"query_status": "ok", "data": [
        {"id": "1", "ioc": "8.8.4.4:443", "ioc_type": "ip:port", "threat_type": "botnet_cc",
         "malware_printable": "Vidar", "confidence_level": 75, "first_seen": "2026-12-01 10:00:00 UTC",
         "last_seen": None, "tags": ["Vidar"]},
        {"id": "2", "ioc": "u.example.org", "ioc_type": "domain", "malware": "win.x",
         "first_seen": "2026-12-01 10:00:00 UTC", "last_seen": "2026-12-01 11:00:00 UTC"},
        {"id": "3", "ioc": "a" * 64, "ioc_type": "sha256_hash", "first_seen": "2026-12-01 10:00:00 UTC"},
        {"id": "4", "ioc": "x", "ioc_type": "unknown_type", "first_seen": "2026-12-01 10:00:00 UTC"},
    ]}
    c = AbuseChCollector()
    c.geoip_factory = staticmethod(lambda: None)
    r = c.normalize({"feodo": [], "threatfox": tf})
    got = {(i.type, i.value): i for i in r.indicators}
    assert set(got) == {("ip", "8.8.4.4"), ("domain", "u.example.org"), ("sha256", "a" * 64)}
    ip = got[("ip", "8.8.4.4")]
    assert (ip.malware, ip.threat, ip.confidence, ip.tags) == ("Vidar", "botnet_cc", 75, ["port:443", "Vidar"])
    assert ip.reference == "https://threatfox.abuse.ch/ioc/1/"
    assert got[("domain", "u.example.org")].last_seen > got[("domain", "u.example.org")].first_seen
    assert len(r.geo_events) == 1  # the geo layer still sees only ip:port


def test_feodo_emits_ip_indicator():
    rec = {"ip_address": "8.8.8.8", "port": 443, "status": "online", "malware": "QakBot",
           "first_seen": "2026-11-01 00:00:00", "last_online": "2026-12-01", "country": "US"}
    c = AbuseChCollector()
    r = c.normalize({"feodo": [rec], "threatfox": None})
    [i] = r.indicators
    assert (i.source, i.type, i.value, i.malware, i.tags) == ("feodo", "ip", "8.8.8.8", "QakBot", ["port:443"])
    assert i.first_seen < i.last_seen


def test_urlhaus_normalize():
    raw = {"query_status": "ok", "urls": [
        {"url": "http://125.47.211.112:42298/i", "url_status": "online", "threat": "malware_download",
         "date_added": "2026-12-11 01:17:06 UTC", "tags": ["Mozi"],
         "urlhaus_reference": "https://urlhaus.abuse.ch/url/1/"},
        {"url": "not a url", "date_added": "2026-12-11 01:17:06 UTC"},
    ]}
    [i] = UrlhausCollector().normalize(raw).indicators
    assert (i.type, i.host, i.tags) == ("url", "125.47.211.112", ["status:online", "Mozi"])
    with pytest.raises(ValueError):
        UrlhausCollector().normalize({"query_status": "unknown_auth_key"})


def test_malwarebazaar_emits_one_row_per_hash():
    raw = {"query_status": "ok", "data": [{
        "sha256_hash": "b" * 64, "sha1_hash": "c" * 40, "md5_hash": "d" * 32,
        "first_seen": "2026-12-11 01:26:09", "signature": "Mirai", "file_type": "elf", "tags": ["Mirai"],
    }]}
    out = MalwareBazaarCollector().normalize(raw).indicators
    assert {i.type for i in out} == {"sha256", "sha1", "md5"}
    assert {i.reference for i in out} == {f"https://bazaar.abuse.ch/sample/{'b' * 64}/"}
    assert out[0].tags == ["file:elf", "Mirai"] and out[0].malware == "Mirai"


async def test_abusech_key_gated_collectors_do_nothing_without_key(monkeypatch):
    from cvenom.collectors import malwarebazaar, urlhaus

    for mod in (urlhaus, malwarebazaar):
        monkeypatch.setattr(mod, "get_settings", lambda: type("S", (), {"abusech_auth_key": None})())
    assert (await UrlhausCollector().run()).indicators == []
    assert (await MalwareBazaarCollector().run()).indicators == []


# --- blocklists ----------------------------------------------------------------

def test_tor_exits_and_truncation_guard():
    lines = "\n".join(f"185.220.{i // 250}.{i % 250 + 1}" for i in range(MIN_TOR_EXITS)) + "\n10.0.0.1\n"
    out = TorExitCollector().normalize(lines).indicators
    assert len(out) == MIN_TOR_EXITS and out[0].threat == "tor_exit"
    c = TorExitCollector()
    with pytest.raises(ValueError):
        c.normalize("1.1.1.1\n")


def test_spamhaus_drop_parses_ndjson_and_skips_metadata():
    v4 = '{"cidr":"1.10.16.0/20","sblid":"SBL256894","rir":"apnic"}\n' \
         '{"type":"metadata","timestamp":1,"records":1}\n'
    v6 = '{"cidr":"2001:678:254::/48","sblid":"SBL697648","rir":"ripencc"}\n'
    out = SpamhausDropCollector().normalize([v4, v6]).indicators
    assert [(i.type, i.value) for i in out] == [("cidr", "1.10.16.0/20"), ("cidr", "2001:678:254::/48")]
    assert out[0].reference == "https://www.spamhaus.org/sbl/query/SBL256894"
    with pytest.raises(ValueError):
        SpamhausDropCollector().normalize(['{"type":"metadata"}'])


# --- MISP actors ---------------------------------------------------------------

def _galaxy(n=100, extra=()):
    values = [{"uuid": f"00000000-0000-4000-8000-{i:012d}", "value": f"Actor{i}"} for i in range(n)]
    return json.dumps({"values": [*values, *extra]}).encode()


def test_misp_actors_normalize():
    apt28 = {
        "uuid": "5b4ee3ea-eee3-4c8e-8323-85ae32658754", "value": "APT28",
        "description": "Russian group",
        "meta": {"synonyms": ["Fancy Bear", "Sofacy"], "country": "ru",
                 "name-attribution": ["Forest Blizzard:x", "G0007:y"],
                 "refs": ["https://attack.mitre.org/groups/G0007", "javascript:x"]},
    }
    c = MispActorsCollector()
    c._etag = '"abc"'
    r = c.normalize(_galaxy(extra=[apt28, {"uuid": "bad", "value": "X"}]))
    a = {x.name: x for x in r.actors}["APT28"]
    assert a.aliases == ["Fancy Bear", "Sofacy", "Forest Blizzard"]
    assert (a.country, a.mitre_id, a.refs) == ("RU", "G0007", ["https://attack.mitre.org/groups/G0007"])
    assert len(r.actors) == 101 and c.state["etag"] == '"abc"'


def test_misp_actors_unchanged_and_truncated():
    assert MispActorsCollector().normalize(None).actors is None
    with pytest.raises(ValueError):
        MispActorsCollector().normalize(_galaxy(n=5))


# --- PoC-in-GitHub --------------------------------------------------------------

README = """# PoC in GitHub
## 2026
### CVE-2026-0006 (2026-03-02)
<code>desc</code>
- [a/CVE-2026-0006-poc](https://github.com/a/CVE-2026-0006-poc)
- [b/other](https://github.com/b/other)
### CVE-2026-0009 (2026-06-01)
- [cduram/NotCVE-2026-0009](https://github.com/cduram/NotCVE-2026-0009)
"""


def test_parse_readme_skips_placeholder_repos():
    assert parse_readme(README) == {
        "CVE-2026-0006": ["https://github.com/a/CVE-2026-0006-poc", "https://github.com/b/other"]
    }


def test_poc_github_baselines_then_emits_new(monkeypatch):
    from cvenom.collectors import pocgithub

    monkeypatch.setattr(pocgithub, "MIN_CVES", 1)
    first = PocInGithubCollector()
    r1 = first.normalize(README.encode())
    assert [c.cve_id for c in r1.cves] == ["CVE-2026-0006"] and r1.cves[0].poc_badge
    assert r1.cve_events == []  # first run: silent baseline
    # ...but the links are stored even then: the baseline must not leave a badge with no PoCs.
    assert [(p.url, p.source) for p in r1.cves[0].pocs] == [
        ("https://github.com/a/CVE-2026-0006-poc", "PoC-in-GitHub"),
        ("https://github.com/b/other", "PoC-in-GitHub"),
    ]
    more = README + "### CVE-2026-1111 (x)\n- [c/p](https://github.com/c/p)\n"
    second = PocInGithubCollector(state=first.state)
    r2 = second.normalize(more.encode())
    [e] = r2.cve_events
    assert (e.cve_id, e.kind, e.detail["url"]) == ("CVE-2026-1111", "poc_published", "https://github.com/c/p")
    assert set(second.state["seen"]) == {"CVE-2026-0006", "CVE-2026-1111"}
    assert r1.pocs_gone == {}  # the baseline run has no earlier list to compare with
    # A third list without CVE-2026-0006: reported as gone for this source.
    third = PocInGithubCollector(state=second.state)
    r3 = third.normalize(("### CVE-2026-1111 (x)\n- [c/p](https://github.com/c/p)\n").encode())
    assert r3.pocs_gone == {"PoC-in-GitHub": ["CVE-2026-0006"]}


def test_poc_github_refuses_truncated_readme():
    with pytest.raises(ValueError):
        PocInGithubCollector().normalize(README.encode())


# --- advisories -----------------------------------------------------------------

def test_ghsa_normalize():
    adv = {
        "ghsa_id": "GHSA-8q4p-mhxr-fq83", "cve_id": "CVE-2026-85989",
        "html_url": "https://github.com/advisories/GHSA-8q4p-mhxr-fq83",
        "summary": "tinyhttp: Open Redirect", "description": "### Summary\n**bad** thing " + "x" * 900,
        "severity": "medium", "published_at": "2026-12-11T00:38:47Z", "withdrawn_at": None,
        "identifiers": [{"type": "GHSA", "value": "GHSA-8q4p"}, {"type": "CVE", "value": "CVE-2026-85989"}],
        "vulnerabilities": [{"package": {"ecosystem": "npm", "name": "@tinyhttp/res"},
                             "vulnerable_version_range": "< 2.2.13", "first_patched_version": "2.2.13"}],
    }
    withdrawn = {**adv, "html_url": "https://github.com/advisories/GHSA-2", "withdrawn_at": "2026-12-12"}
    [s] = GithubAdvisoryCollector().normalize([adv, withdrawn, {"bad": 1}]).stories
    assert (s.source, s.cve_ids) == ("GitHub Advisories", ["CVE-2026-85989"])
    assert s.summary.startswith("Summary bad thing") and len(s.summary) <= 600
    assert s.details["packages"][0]["patched"] == "2.2.13" and s.details["severity"] == "medium"


def test_cisa_ics_takes_cves_from_full_text_and_trims_summary():
    body = """<?xml version="1.0"?><rss version="2.0"><channel><title>ICS</title>
    <item><title>Sungrow Logger1000A</title>
    <link>https://www.cisa.gov/news-events/ics-advisories/icsa-26-344-04</link>
    <description>&lt;p&gt;View CSAF&lt;/p&gt;&lt;h2&gt;Summary&lt;/h2&gt;&lt;p&gt;Bad.&lt;/p&gt;""" \
        + "&lt;p&gt;" + ("padding " * 200) + "CVE-2026-1234 and CVE-2026-5678&lt;/p&gt;" + """</description>
    <pubDate>Wed, 10 Dec 2026 12:00:00 GMT</pubDate></item></channel></rss>"""
    [s] = CisaIcsCollector().normalize(body.encode()).stories
    assert s.source == "CISA ICS"
    assert s.cve_ids == ["CVE-2026-1234", "CVE-2026-5678"]
    assert s.summary.startswith("Summary Bad.") and len(s.summary) <= 600
