"""The user's own software: what matches, what does not, and who can see it."""

from datetime import timedelta

import pytest
from sqlalchemy import select
from test_read_api import NOW, bearer, client, cve, get, make_app, mk_user, secrets_key, story  # noqa: F401

from cvenom.models import CveEvent, SoftwareItem, Story, User, WatchItem


def entry(product, lo=None, fixed=None, vendor="fortinet", **kw):
    return {"vendor": vendor, "product": product, "introduced": lo, "fixed": fixed, "last_affected": None, "source": "NVD", **kw}


@pytest.fixture
async def me(db_session):
    user = mk_user(db_session)
    headers, _ = bearer(db_session, user)
    async with client(make_app(db_session)) as c:
        c.headers.update(headers)
        c.user = user
        yield c


async def add(me, *rows):
    r = await me.post("/api/software", json={"items": [dict(zip(("vendor", "product", "version"), x, strict=False)) for x in rows]})
    assert r.status_code == 200, r.text
    return r.json()


async def ids(me, query):
    return sorted(i["cve_id"][-1] for i in (await me.get(f"/api/cves?{query}")).json()["items"])


async def test_only_the_users_version_is_matched(db_session, me):
    keys = ["fortinet", "fortinet:fortios"]
    cve(db_session, "CVE-2026-0001", vendor_keys=keys, kev=True, affected_versions=[entry("fortios", "7.4.0", "7.4.5")])
    cve(db_session, "CVE-2026-0002", vendor_keys=keys, affected_versions=[entry("fortios", "7.2.0", "7.2.9")])
    cve(db_session, "CVE-2026-0003", vendor_keys=keys)  # names the product, versions not published
    cve(db_session, "CVE-2026-0005", vendor_keys=keys, affected_versions=[entry("fortios")])  # nor here
    cve(db_session, "CVE-2026-0004", vendor_keys=["fortinet", "fortinet:fortiweb"], affected_versions=[entry("fortiweb")])
    assert await add(me, ("Fortinet", "FortiOS", "7.4.4"), ("Fortinet", "FortiOS", "7.4.4"), ("Acme", "Nope", "1")) == {
        "added": 2, "skipped": 1}
    nope, forti = (await me.get("/api/software")).json()
    assert (forti["label"], forti["affected"], forti["unconfirmed"], forti["exploited"], forti["known"]) == (
        "Fortinet FortiOS", 1, 2, 1, True)
    assert nope["known"] is False
    assert await ids(me, f"software={forti['id']}") == await ids(me, "mine=1") == ["1", "3", "5"]
    # any version: everything about the product
    await add(me, ("fortinet", "fortios"))
    assert await ids(me, "mine=1") == ["1", "2", "3", "5"]


async def test_kev_names_the_family_before_nvd_names_the_product(db_session, me):
    cve(db_session, "CVE-2026-0001", vendor_keys=["microsoft", "microsoft:windows"])
    cve(db_session, "CVE-2026-0002", vendor_keys=["microsoft", "microsoft:windows", "microsoft:windows 11 25h2"],
        affected_versions=[entry("windows 11 25h2", vendor="microsoft")])
    await add(me, ("Microsoft", "Windows Server 2019", "10.0.17763.1"))
    assert await ids(me, "mine=1") == ["1"]


async def test_a_publishers_product_names_do_not_rule_out_the_family(db_session, me):
    cve(db_session, "CVE-2026-0001", vendor_keys=["microsoft", "microsoft:windows"],
        affected_versions=[entry("Windows Server 2019 (Core)", vendor="Microsoft", source="CNA")])
    await add(me, ("Microsoft", "Windows Server 2019", "10.0.17763.1"))
    assert await ids(me, "mine=1") == ["1"]


async def test_packages_match_across_ecosystem_names(db_session, me):
    from cvenom.vendors import derive_keys

    v = [entry("lodash", None, "4.17.21", vendor=None, ecosystem="npm", source="OSV"),
         entry("requests", "2.0", "2.32", vendor=None, ecosystem="pip", source="GHSA")]
    assert derive_keys(v, []) == {"npm:lodash", "pypi:requests"}
    cve(db_session, "CVE-2026-0001", vendor_keys=sorted(derive_keys(v, [])), affected_versions=v)
    await add(me, ("npm", "lodash", "4.17.21"), ("pypi", "requests", "2.31.0"))
    got = {i["label"]: i["affected"] for i in (await me.get("/api/software")).json()}
    assert got == {"npm lodash": 0, "pypi requests": 1}


async def test_private_and_bounded(db_session, me, monkeypatch):
    from cvenom.api import routes_software

    assert (await get(db_session, "/api/software")).status_code == 401
    assert (await get(db_session, "/api/cves?software=1")).status_code == 401
    other = User(email="other@example.com", password_hash="x", role="member", is_active=True)
    db_session.add(other)
    db_session.flush()
    theirs = SoftwareItem(user_id=other.id, vendor="a", product="b", version="", label="A B")
    db_session.add(theirs)
    db_session.flush()
    assert (await me.get(f"/api/cves?software={theirs.id}")).status_code == 404
    assert (await me.delete(f"/api/software/{theirs.id}")).status_code == 404
    monkeypatch.setattr(routes_software, "MAX_SOFTWARE", 2)
    await add(me, ("a", "b"), ("a", "c"))
    assert (await me.post("/api/software", json={"items": [{"vendor": "a", "product": "d"}]})).status_code == 409
    assert (await me.post("/api/software", json={"items": [{"vendor": "--", "product": "d"}]})).status_code == 422
    assert (await me.delete("/api/software")).status_code == 204
    assert db_session.scalars(select(SoftwareItem.user_id)).all() == [other.id]


async def test_brief_puts_my_software_and_my_vendors_breaches_first(db_session, me):
    c = cve(db_session, "CVE-2026-0001", kev=True, vendor_keys=["fortinet", "fortinet:fortios"],
            affected_versions=[entry("fortios", "7.4.0", "7.4.5")])
    db_session.add(CveEvent(cve_id=c.cve_id, kind="kev_added", source="CISA KEV", occurred_at=NOW, created_at=NOW))
    db_session.add(WatchItem(user_id=me.user.id, vendor="box", label="Box"))
    for n, (name, domain) in enumerate((("Box", "box.com"), ("Dropbox", "dropbox.com"), ("Legal Shop", "box.example.org"))):
        db_session.add(Story(url=f"https://haveibeenpwned.com/Breach/{n}", content_hash=f"h{n}", source="Have I Been Pwned",
                             title=f"{name} data breach: 5 accounts", published=NOW, details={"name": name, "domain": domain}))
    db_session.flush()
    await add(me, ("Fortinet", "FortiOS", "7.4.4"))
    b = (await me.get("/api/brief")).json()
    assert [(i["cve_id"], i["runs"]) for i in b["vendors"]["items"]] == [("CVE-2026-0001", ["Fortinet FortiOS 7.4.4"])]
    assert b["watching"] == 2 and [s["title"] for s in b["breaches"]] == ["Box data breach: 5 accounts"]
    assert b["stories"] == []  # breach records are not news
    assert (await me.get("/api/stories?kind=breach")).json()["total"] == 3
    assert (await me.get("/api/stories")).json()["total"] == 0


async def test_coverage_page(db_session):
    c = cve(db_session, "CVE-2026-0001", kev=True)
    db_session.add(CveEvent(cve_id=c.cve_id, kind="kev_added", source="CISA KEV", occurred_at=NOW))
    db_session.flush()
    for n, source in enumerate(("A", "B", "ransomware.live")):
        story(db_session, n, cve_ids=["CVE-2026-0001"], published=NOW - timedelta(hours=n)).source = source
    db_session.flush()
    url = db_session.scalar(select(Story.url).where(Story.source == "A"))
    r = await get(db_session, f"/api/coverage?url={url}")
    assert r.status_code == 200, r.text
    d = r.json()
    assert [a["source"] for a in d["articles"]] == ["B"]
    assert [x["cve_id"] for x in d["cves"]] == ["CVE-2026-0001"] and [e["kind"] for e in d["events"]] == ["kev_added"]
    hidden = db_session.scalar(select(Story.url).where(Story.source == "ransomware.live"))
    for u in (hidden, "https://nope.test/"):
        assert (await get(db_session, f"/api/coverage?url={u}")).status_code == 404
