from pydantic import SecretStr
import json
from datetime import UTC, datetime, timedelta
from pathlib import Path
from types import SimpleNamespace

import httpx
import pytest
import respx

from cvenom.collectors import base, nvd
from cvenom.collectors.nvd import NVD_URL, NvdCollector

FIXTURE = Path(__file__).parent.parent / "fixtures" / "nvd_page.json"
FMT = "%Y-%m-%dT%H:%M:%S.%f"


@pytest.fixture
def page():
    return json.loads(FIXTURE.read_text())


@pytest.fixture(autouse=True)
def fast_sleep(monkeypatch):
    calls = []

    async def fake(delay):
        calls.append(delay)

    monkeypatch.setattr(base, "_sleep", fake)
    monkeypatch.setattr(nvd, "_sleep", fake)
    return calls


@pytest.fixture
def settings(monkeypatch):
    s = SimpleNamespace(nvd_api_key=None, backfill_days=90)
    monkeypatch.setattr(nvd, "get_settings", lambda: s)
    return s


def test_normalize_maps_fields(page, settings):
    res = NvdCollector().normalize([page])
    by_id = {c.cve_id: c for c in res.cves}
    assert set(by_id) == {"CVE-2026-1001", "CVE-2026-1002", "CVE-2026-1003"}

    a = by_id["CVE-2026-1001"]
    assert a.cvss == 9.8  # Primary preferred over Secondary
    assert a.published == datetime(2026, 10, 30, 14, 15, 8, 123000, tzinfo=UTC)
    assert a.published.utcoffset() == timedelta(0)
    assert a.summary == "Heap overflow in Example Server <b>allows</b> RCE."  # raw, en

    b = by_id["CVE-2026-1002"]
    assert b.cvss == 7.5  # v3.0 fallback
    assert b.published.tzinfo is not None

    c = by_id["CVE-2026-1003"]
    assert c.cvss is None
    assert c.summary == "Unrated issue in Example Library."


def test_normalize_skips_record_missing_id(page, settings):
    page["vulnerabilities"].insert(0, {"cve": {"published": "2026-10-30T00:00:00.000"}})
    res = NvdCollector().normalize([page])
    assert len(res.cves) == 3


@respx.mock
async def test_fetch_sends_window_params_no_key(page, settings):
    route = respx.get(NVD_URL).respond(json=page)
    since = datetime(2026, 10, 21, tzinfo=UTC)
    pages = await NvdCollector().fetch(since=since)
    assert len(pages) == 1
    req = route.calls[0].request
    assert req.url.params["lastModStartDate"] == "2026-10-21T00:00:00.000"
    datetime.strptime(req.url.params["lastModEndDate"], FMT)
    assert "pubStartDate" not in req.url.params
    assert req.url.params["resultsPerPage"] == "2000"
    assert "apiKey" not in req.headers


@respx.mock
async def test_fetch_sends_api_key_header(page, settings):
    settings.nvd_api_key = SecretStr("sekret")
    route = respx.get(NVD_URL).respond(json=page)
    await NvdCollector().fetch(since=datetime.now(UTC) - timedelta(days=1))
    assert route.calls[0].request.headers["apiKey"] == "sekret"


@respx.mock
async def test_fetch_paginates_and_sleeps(page, settings, fast_sleep, monkeypatch):
    monkeypatch.setattr(nvd, "PAGE_SIZE", 2)
    vulns = page["vulnerabilities"]
    p1 = {**page, "totalResults": 3, "vulnerabilities": vulns[:2]}
    p2 = {**page, "totalResults": 3, "startIndex": 2, "vulnerabilities": vulns[2:]}
    route = respx.get(NVD_URL).mock(
        side_effect=[httpx.Response(200, json=p1), httpx.Response(200, json=p2)]
    )
    pages = await NvdCollector().fetch(since=datetime.now(UTC) - timedelta(days=1))
    assert [c.request.url.params["startIndex"] for c in route.calls] == ["0", "2"]
    assert fast_sleep == [6.0]
    assert len(NvdCollector().normalize(pages).cves) == 3


@respx.mock
async def test_fetch_fails_past_max_pages_per_window(page, settings, monkeypatch):
    monkeypatch.setattr(nvd, "PAGE_SIZE", 2)
    monkeypatch.setattr(nvd, "MAX_PAGES_PER_WINDOW", 3)
    route = respx.get(NVD_URL).respond(json={**page, "totalResults": 10**9})
    collector = NvdCollector(since=datetime.now(UTC) - timedelta(days=1))
    assert (await collector.run()).cves == []
    assert "MAX_PAGES_PER_WINDOW" in str(collector.last_error)
    assert route.call_count == 3


@respx.mock
async def test_fetch_sleep_shorter_with_key(page, settings, fast_sleep, monkeypatch):
    monkeypatch.setattr(nvd, "PAGE_SIZE", 2)
    settings.nvd_api_key = SecretStr("k")
    p = {**page, "totalResults": 4}
    respx.get(NVD_URL).mock(
        side_effect=[httpx.Response(200, json=p), httpx.Response(200, json=p)]
    )
    await NvdCollector().fetch(since=datetime.now(UTC) - timedelta(days=1))
    assert fast_sleep == [0.6]


@respx.mock
async def test_fetch_splits_window_over_120_days(page, settings):
    empty = {**page, "totalResults": 0, "vulnerabilities": []}
    route = respx.get(NVD_URL).respond(json=empty)
    await NvdCollector().fetch(since=datetime.now(UTC) - timedelta(days=300))
    assert len(route.calls) == 3
    prev_end = None
    for call in route.calls:
        p = call.request.url.params
        start = datetime.strptime(p["lastModStartDate"], FMT)
        end = datetime.strptime(p["lastModEndDate"], FMT)
        assert end - start <= timedelta(days=120)
        if prev_end is not None:
            assert start >= prev_end
        prev_end = end


@respx.mock
async def test_default_since_uses_backfill_days(page, settings):
    settings.backfill_days = 10
    route = respx.get(NVD_URL).respond(json=page)
    await NvdCollector().fetch()
    p = route.calls[0].request.url.params
    start = datetime.strptime(p["lastModStartDate"], FMT)
    end = datetime.strptime(p["lastModEndDate"], FMT)
    assert timedelta(days=9, hours=23) < end - start < timedelta(days=10, minutes=1)


def test_registered():
    assert base.REGISTRY["nvd"] is NvdCollector
    assert NvdCollector.cadence_seconds == 7200


@respx.mock
async def test_fetch_honors_self_since(page, settings):
    route = respx.get(NVD_URL).respond(json=page)
    since = datetime.now(UTC) - timedelta(days=2)
    await NvdCollector(since=since).fetch()
    p = route.calls[0].request.url.params
    start = datetime.strptime(p["lastModStartDate"], FMT)
    end = datetime.strptime(p["lastModEndDate"], FMT)
    assert timedelta(days=1, hours=23) < end - start < timedelta(days=2, minutes=1)


# --- poison records must not fail the run (#8) ---


@pytest.mark.parametrize("poison", ["garbage", None, 5, ["x"], {"cve": "not-a-dict"}, {"cve": {"id": 7}}])
def test_non_dict_or_malformed_record_skipped_others_kept(page, settings, poison, caplog):
    page["vulnerabilities"].insert(1, poison)
    with caplog.at_level("WARNING"):
        res = NvdCollector().normalize([page])
    assert {c.cve_id for c in res.cves} == {"CVE-2026-1001", "CVE-2026-1002", "CVE-2026-1003"}


def test_non_dict_page_skipped(page, settings):
    res = NvdCollector().normalize(["garbage", None, page])
    assert len(res.cves) == 3


def test_invalid_cve_id_skipped(page, settings):
    page["vulnerabilities"][0]["cve"]["id"] = "CVE-1<img src=x>"
    res = NvdCollector().normalize([page])
    assert {c.cve_id for c in res.cves} == {"CVE-2026-1002", "CVE-2026-1003"}


# --- detail fields (radar refinements, spec D) ---


def _metric(vec, sev, score, typ):
    return {"type": typ, "cvssData": {"baseScore": score, "vectorString": vec, "baseSeverity": sev}}


def test_nvd_maps_vector_severity_cwes_refs_last_modified(settings):
    rec = {"vulnerabilities": [{"cve": {
        "id": "CVE-2026-2001",
        "published": "2026-11-01T00:00:00.000",
        "lastModified": "2026-11-03T12:30:00.000",
        "descriptions": [{"lang": "en", "value": "x"}],
        "metrics": {"cvssMetricV31": [
            _metric("CVSS:3.1/SECONDARY", "LOW", 2.0, "Secondary"),
            _metric("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", "CRITICAL", 9.8, "Primary"),
        ]},
        "weaknesses": [
            {"description": [{"lang": "en", "value": "CWE-79"}]},
            {"description": [{"lang": "en", "value": "NVD-CWE-noinfo"}]},
        ],
        "references": (
            [{"url": f"https://example.com/{i}", "tags": ["Vendor Advisory"]} for i in range(24)]
            + [{"url": "http://abc.onion/x", "tags": []}]
        ),
    }}]}
    c = NvdCollector().normalize([rec]).cves[0]
    assert c.cvss == 9.8
    assert c.cvss_vector == "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
    assert c.cvss_severity == "CRITICAL"
    assert c.cwes == ["CWE-79"]
    assert len(c.references) == 20
    assert not any("onion" in r.url for r in c.references)
    assert c.references[0].tags == ["Vendor Advisory"]
    assert c.last_modified == datetime(2026, 11, 3, 12, 30, tzinfo=UTC)


def _ssvc_entry(options, role="CISA Coordinator"):
    return {"source": "x", "ssvcData": {"role": role, "version": "2.0.3", "options": options}}


_CISA = [{"exploitation": "active"}, {"automatable": "yes"}, {"technicalImpact": "total"}]
_SUPPLIER = [{"exploitation": "none"}, {"automatable": "no"}, {"technicalImpact": "partial"}]


@pytest.mark.parametrize("entries, expected", [
    ([_ssvc_entry(_SUPPLIER, "Supplier"), _ssvc_entry(_CISA)],
     {"exploitation": "active", "automatable": "yes", "technical_impact": "total"}),
    ([_ssvc_entry(_SUPPLIER, "Supplier")], None),
    ([_ssvc_entry(_CISA[:2])], None),
    ([_ssvc_entry([{"exploitation": "maybe"}, *_CISA[1:]])], None),
    (["junk"], None),
    (7, None),
])
def test_nvd_ssvc_takes_cisas_and_never_fails_the_record(settings, entries, expected):
    rec = {"vulnerabilities": [{"cve": {"id": "CVE-2026-2003", "metrics": {"ssvcV203": entries}}}]}
    [c] = NvdCollector().normalize([rec]).cves
    assert (c.ssvc.model_dump() if c.ssvc else None) == expected


def test_nvd_record_without_metrics_or_weaknesses(settings):
    rec = {"vulnerabilities": [{"cve": {"id": "CVE-2026-2002", "descriptions": []}}]}
    res = NvdCollector().normalize([rec])
    assert len(res.cves) == 1
    c = res.cves[0]
    assert c.cvss is None and c.cvss_vector is None and c.cvss_severity is None
    assert c.cwes is None and c.references is None and c.last_modified is None


@pytest.mark.parametrize("bad", ["not-a-date", 12, ["x"], {"a": 1}])
def test_nvd_bad_last_modified_keeps_record(settings, bad):
    rec = {"vulnerabilities": [{"cve": {"id": "CVE-2026-2003", "lastModified": bad}}]}
    res = NvdCollector().normalize([rec])
    assert len(res.cves) == 1 and res.cves[0].last_modified is None


@pytest.mark.parametrize(
    "cve_extra",
    [
        {"weaknesses": ["x", None, 5]},
        {"weaknesses": [{"description": "CWE-79"}, {"description": [None, "x", 3]}]},
        {"weaknesses": 5},
        {"weaknesses": "CWE-79"},
        {"references": ["x", None, 5]},
        {"references": 5},
        {"references": "http://x"},
    ],
)
def test_nvd_malformed_detail_shapes_keep_record(settings, cve_extra):
    rec = {"vulnerabilities": [{"cve": {"id": "CVE-2026-2004", **cve_extra}}]}
    res = NvdCollector().normalize([rec])
    assert len(res.cves) == 1
    assert res.cves[0].cwes is None and res.cves[0].references is None


@pytest.mark.parametrize(
    ("refs", "expected"),
    [
        ([{"url": "https://msrc.example/a", "tags": ["Patch", "Vendor Advisory"]}], True),
        ([{"url": "https://x.example/a", "tags": ["Third Party Advisory"]}], None),  # no tag != no patch
        ([{"url": "https://x.example/a"}], None),
        (None, None),
    ],
)
def test_nvd_patch_tag_sets_patch_available(settings, refs, expected):
    cve = {"id": "CVE-2026-2005", **({"references": refs} if refs is not None else {})}
    res = NvdCollector().normalize([{"vulnerabilities": [{"cve": cve}]}])
    assert res.cves[0].patch_available is expected


def test_nvd_fixed_version_sets_patch_available(page, settings):
    res = NvdCollector().normalize([page])
    # CVE-2026-1001 has a vulnerable CPE match ending before 22.7R2.6 (a fixed version).
    assert next(c for c in res.cves if c.cve_id == "CVE-2026-1001").patch_available is True
    assert next(c for c in res.cves if c.cve_id == "CVE-2026-1002").patch_available is None  # no fixed version


def test_nvd_cpe_versions(page, settings):
    res = NvdCollector().normalize([page])
    a = next(c for c in res.cves if c.cve_id == "CVE-2026-1001")
    assert [v.model_dump() for v in a.affected_versions] == [{
        "product": "connect secure", "vendor": "ivanti", "ecosystem": None,
        "introduced": "22.7R2", "fixed": "22.7R2.6", "last_affected": None, "source": "NVD",
    }]  # the non-vulnerable match is skipped
    assert next(c for c in res.cves if c.cve_id == "CVE-2026-1002").affected_versions is None

    exact = nvd._cpe_versions([{"nodes": [{"cpeMatch": [
        {"vulnerable": True, "criteria": "cpe:2.3:a:acme:widget:1.4.2:*:*:*:*:*:*:*"},
        {"vulnerable": True, "criteria": "cpe:2.3:a:acme:widget:*:*:*:*:*:*:*:*"},
        {"vulnerable": True, "criteria": "cpe:2.3:a:acme:widget:-:*:*:*:*:*:*:*"},
    ]}]}])
    assert len(exact) == 1
    assert exact[0]["introduced"] == exact[0]["last_affected"] == "1.4.2"
    assert nvd._cpe_versions("garbage") is None
    assert nvd._cpe_versions([{"nodes": "x"}, None]) is None


def test_parse_cpe_escapes():
    assert nvd.parse_cpe(r"cpe:2.3:a:a\:b:my_prod:1.0:*:*:*:*:*:*:*") == ("a:b", "my prod", "1.0")


@pytest.mark.parametrize("bad", ["", "nope", "cpe:2.2:a:x:y", "cpe:2.3:a:x", "cpe:2.3:a:x::1", None, 5])
def test_parse_cpe_rejects_garbage(bad):
    assert nvd.parse_cpe(bad) is None


def _track(db, *ids, nvd_data=False):
    from cvenom.models import Cve
    for i in ids:
        db.add(Cve(cve_id=i, kev=False, poc_badge=False, affected=[], summary="",
                   last_modified=datetime(2026, 1, 1, tzinfo=UTC) if nvd_data else None))
    db.flush()


def test_prepare_queues_cves_without_nvd_data_after_the_cursor_and_wraps(db_session, settings, monkeypatch):
    monkeypatch.setattr(nvd, "BACKFILL_NO_KEY", 2)
    _track(db_session, "CVE-2026-0001", "CVE-2026-0002", "CVE-2026-0003")
    _track(db_session, "CVE-2026-0004", nvd_data=True)  # has NVD data: never queued
    state: dict = {}
    NvdCollector.prepare(db_session, state)
    assert state["backfill_ids"] == ["CVE-2026-0001", "CVE-2026-0002"]
    state = {"backfill_after": "CVE-2026-0002"}
    NvdCollector.prepare(db_session, state)
    assert state["backfill_ids"] == ["CVE-2026-0003", "CVE-2026-0001"]  # wrapped to the start


@respx.mock
async def test_fetch_backfills_by_id_and_a_failure_only_stops_the_backfill(page, settings, fast_sleep):
    empty = {**page, "totalResults": 0, "vulnerabilities": []}
    one = {**page, "totalResults": 1, "vulnerabilities": page["vulnerabilities"][:1]}

    def respond(request):
        cve_id = request.url.params.get("cveId")
        if cve_id is None:
            return httpx.Response(200, json=empty)
        return httpx.Response(400) if cve_id == "CVE-2026-0003" else httpx.Response(200, json=one)

    respx.get(NVD_URL).mock(side_effect=respond)
    c = NvdCollector(state={"backfill_ids": ["CVE-2026-0001", "CVE-2026-0002", "CVE-2026-0003", "CVE-2026-0004"]})
    res = await c.run()
    assert c.last_error is None  # the window run still succeeds
    assert len(res.cves) == 2  # two backfilled records ingested
    assert c.state["backfill_after"] == "CVE-2026-0002"  # resume at the one that failed
    assert "backfill_ids" not in c.state  # never persisted


@respx.mock
async def test_fetch_parses_each_page_as_it_arrives(page, settings):
    # Memory: fetch keeps parsed records, never the raw JSON, and normalize gives the same result.
    respx.get(NVD_URL).respond(json=page)
    pages = await NvdCollector().fetch(since=datetime(2026, 10, 21, tzinfo=UTC))
    assert all(isinstance(p, nvd._ParsedPage) for p in pages)
    assert NvdCollector().normalize(pages) == NvdCollector().normalize([page])


def _cna(*items):
    out = nvd._cna_versions([{"source": "x", "affectedData": list(items)}])
    return [(v["vendor"], v["product"], v["introduced"], v["fixed"], v["last_affected"]) for v in out or []]


def test_publisher_products_fill_in_when_nvd_lists_none(page, settings):
    affected = [{"affectedData": [{"vendor": "dani-garcia", "product": "vaultwarden",
                                   "versions": [{"version": "< 1.36.0", "status": "affected"}]}]}]
    cve = {"id": "CVE-2026-47158", "affected": affected}
    [c] = NvdCollector().normalize([{"vulnerabilities": [{"cve": cve}]}]).cves
    assert [v.model_dump() for v in c.affected_versions] == [{
        "product": "vaultwarden", "vendor": "dani-garcia", "ecosystem": None,
        "introduced": None, "fixed": "1.36.0", "last_affected": None, "source": "CNA",
    }]
    assert c.patch_available is True
    # NVD's own list wins when it has one.
    for item in page["vulnerabilities"]:
        item["cve"]["affected"] = affected
    a = next(c for c in NvdCollector().normalize([page]).cves if c.cve_id == "CVE-2026-1001")
    assert {v.source for v in a.affected_versions} == {"NVD"}


@pytest.mark.parametrize("version, expected", [
    ({"version": ">= 1.0, < 1.2.3"}, ("1.0", "1.2.3", None)),
    ({"version": "<=24.04 MR1"}, (None, None, "24.04 MR1")),
    ({"version": "?", "lessThan": "8.0.5-2.1"}, (None, "8.0.5-2.1", None)),
    ({"version": "= 1.5"}, ("1.5", None, "1.5")),
    ({"version": "1.0"}, ("1.0", None, "1.0")),
    ({"version": "0", "lessThan": "2.1"}, (None, "2.1", None)),
    ({"version": "1.1", "lessThanOrEqual": "1.9"}, ("1.1", None, "1.9")),
    ({"version": "3.0", "lessThan": "*"}, ("3.0", None, None)),
    ({"version": "n/a"}, (None, None, None)),
    ({"version": "1da177e4c3f4", "lessThan": "abc123", "versionType": "git"}, (None, None, None)),
    ({"version": 5}, (None, None, None)),
])
def test_cna_version_shapes(version, expected):
    assert _cna({"vendor": "V", "product": "P", "versions": [{"status": "affected", **version}]}) == [
        ("V", "P", *expected)]


def test_cna_skips_unaffected_and_unnamed_products():
    fixed = {"version": "2.0", "lessThan": "*", "status": "unaffected"}
    assert _cna({"vendor": "n/a", "product": "n/a", "versions": [{"version": "n/a", "status": "affected"}]}) == []
    assert _cna({"vendor": "V", "product": "P", "defaultStatus": "unaffected", "versions": [fixed]}) == []
    # Affected except some versions: the product is known, the range is not claimed.
    assert _cna({"vendor": "Unknown", "product": "P", "defaultStatus": "affected", "versions": [fixed]}) == [
        (None, "P", None, None, None)]
    assert nvd._cna_versions("garbage") is None
    assert nvd._cna_versions([None, {"affectedData": [None, {"product": 3}]}]) is None
