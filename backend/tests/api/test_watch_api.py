"""Vendor watchlist and the daily brief."""

from datetime import timedelta

import pytest
from sqlalchemy import func, select
from test_read_api import NOW, bearer, client, cve, get, make_app, mk_user, secrets_key, story  # noqa: F401

from cvenom.api import routes_watch
from cvenom.auth.passwords import hash_password
from cvenom.db import upsert_cve
from cvenom.models import Cve, CveEvent, FollowedCve, Story, User, WatchItem
from cvenom.schemas import NormalizedCve


def ms(db, n, **kw):
    kw.setdefault("vendor_keys", ["microsoft", "microsoft:windows server 2019"])
    return cve(db, f"CVE-2026-{n:04}", **kw)


def event(db, c, kind, *, learned, occurred=None, source="CISA KEV"):
    db.add(CveEvent(cve_id=c.cve_id, kind=kind, source=source, occurred_at=occurred or learned, created_at=learned))
    db.flush()


def ids(section):
    return [i["cve_id"] for i in section["items"]]


@pytest.fixture
async def me(db_session):
    user = mk_user(db_session)
    headers, _ = bearer(db_session, user)
    async with client(make_app(db_session)) as c:
        c.headers.update(headers)
        c.user = user
        yield c


async def test_guests_have_no_watchlist_but_can_read_the_brief(db_session):
    for path in ("/api/watchlist", "/api/vendors", "/api/cves?mine=1"):
        assert (await get(db_session, path)).status_code == 401
    r = await get(db_session, "/api/brief")
    assert r.status_code == 200 and r.json()["watching"] == 0
    assert (await get(db_session, "/api/brief", public_read=False)).status_code == 401


async def test_follow_list_and_unfollow(db_session, me):
    ms(db_session, 1, kev=True, kev_added=NOW.date(), kev_due=NOW.date(), affected=["Microsoft Windows"])
    ms(db_session, 2, published=NOW - timedelta(days=2), vendor_keys=["microsoft"], summary="Flaw in Windows Kernel")
    ms(db_session, 3, published=NOW - timedelta(days=2), vendor_keys=["microsoft", "microsoft:edge"])
    found = (await me.get("/api/vendors?q=micro")).json()
    assert found == [{"vendor": "microsoft", "label": "Microsoft", "cves": 3}]

    r = await me.post("/api/watchlist", json={"vendor": "Microsoft", "product": "Windows"})
    assert r.status_code == 201
    item = r.json()
    assert (item["label"], item["product"]) == ("Microsoft", "windows")
    # the listed product, and a new CVE that only its summary ties to the product; not Edge
    assert (item["exploited"], item["new"], item["due"], item["exploits"]) == (1, 1, 1, 0)
    mine = (await me.get("/api/cves?mine=1")).json()["items"]
    assert {i["cve_id"] for i in mine} == {"CVE-2026-0001", "CVE-2026-0002"}
    link = (await me.get("/api/cves?vendor=microsoft&product=windows&status=exploited&added=month")).json()
    assert link["total"] == item["exploited"]

    assert (await me.post("/api/watchlist", json={"vendor": "microsoft", "product": "windows"})).status_code == 409
    assert (await me.post("/api/watchlist", json={"vendor": "micros0ft"})).status_code == 404
    assert (await me.post("/api/watchlist", json={"vendor": "microsoft", "product": "!!"})).status_code == 422
    assert (await me.delete(f"/api/watchlist/{item['id']}")).status_code == 204
    assert (await me.get("/api/watchlist")).json() == []
    assert (await me.get("/api/cves?mine=1")).json()["total"] == 0


async def test_each_followed_row_gets_its_own_counts(db_session, me):
    """An old CVE still counts when its exploit, KEV listing or deadline is recent."""
    old = NOW - timedelta(days=900)
    event(db_session, ms(db_session, 1, published=old), "poc_published", learned=NOW - timedelta(days=2))
    event(db_session, ms(db_session, 2, published=old), "poc_published", learned=NOW - timedelta(days=60))
    ms(db_session, 3, published=old, kev=True, kev_added=old.date(), kev_due=NOW.date() + timedelta(days=3))
    ms(db_session, 4, published=NOW - timedelta(days=2), vendor_keys=["microsoft", "microsoft:edge"])
    cve(db_session, "CVE-2026-0009", published=old, vendor_keys=["cisco"], kev=True, kev_added=NOW.date())
    cve(db_session, "CVE-2026-0010", published=old, vendor_keys=["adobe"])
    for body in ({"vendor": "microsoft"}, {"vendor": "microsoft", "product": "edge"}, {"vendor": "cisco"},
                 {"vendor": "adobe"}):
        assert (await me.post("/api/watchlist", json=body)).status_code == 201
    rows = {
        (w["vendor"], w["product"]): (w["exploited"], w["exploits"], w["new"], w["due"])
        for w in (await me.get("/api/watchlist")).json()
    }
    assert rows == {
        ("microsoft", ""): (0, 1, 1, 1), ("microsoft", "edge"): (0, 0, 1, 0),
        ("cisco", ""): (1, 0, 0, 0), ("adobe", ""): (0, 0, 0, 0),
    }


async def test_a_watchlist_is_private_and_capped(db_session, me, monkeypatch):
    ms(db_session, 1)
    other = User(email="o@example.com", password_hash=hash_password("correct horse battery"), role="admin", is_active=True)
    db_session.add(other)
    db_session.flush()
    theirs = WatchItem(user_id=other.id, vendor="microsoft", label="Microsoft")
    db_session.add(theirs)
    db_session.flush()
    assert (await me.get("/api/watchlist")).json() == []
    assert (await me.delete(f"/api/watchlist/{theirs.id}")).status_code == 404
    monkeypatch.setattr(routes_watch, "MAX_WATCH_ITEMS", 0)
    r = await me.post("/api/watchlist", json={"vendor": "microsoft"})
    assert (r.status_code, r.json()) == (409, {"error": "watchlist_full"})


async def test_brief_puts_followed_vendors_first_and_says_why(db_session, me):
    hour = NOW - timedelta(hours=1)
    kev = ms(db_session, 1, kev=True, kev_added=NOW.date())
    event(db_session, kev, "kev_added", learned=hour, occurred=NOW - timedelta(hours=20))
    # published days ago, scored just now: still news
    ms(db_session, 2, published=NOW - timedelta(days=5), cvss=9.8, scored_at=hour)
    ms(db_session, 3, published=NOW - timedelta(days=5), cvss=9.8, scored_at=NOW - timedelta(days=4))
    # an old listing that a feed only imported today is not news
    old = ms(db_session, 4, kev=True)
    event(db_session, old, "kev_added", learned=hour, occurred=NOW - timedelta(days=900))
    other = cve(db_session, "CVE-2026-0009", vendor_keys=["cisco"], kev=True, kev_added=NOW.date())
    event(db_session, other, "kev_added", learned=hour)

    guest = (await get(db_session, "/api/brief")).json()
    assert set(ids(guest["exploited"])) == {"CVE-2026-0001", "CVE-2026-0009"}

    await me.post("/api/watchlist", json={"vendor": "microsoft"})
    b = (await me.get("/api/brief")).json()
    assert ids(b["vendors"]) == ["CVE-2026-0001", "CVE-2026-0002"]
    assert ids(b["exploited"]) == ["CVE-2026-0009"]
    first, second = b["vendors"]["items"]
    assert [x["kind"] for x in first["reasons"]] == ["kev_added"] and first["follows"] == ["microsoft"]
    assert [x["kind"] for x in second["reasons"]] == ["scored"]


async def test_marking_read_hides_only_what_the_brief_showed(db_session, me):
    c = cve(db_session, "CVE-2026-0001", kev=True, kev_added=NOW.date())
    event(db_session, c, "kev_added", learned=NOW - timedelta(hours=1))
    b = (await me.get("/api/brief")).json()
    assert ids(b["exploited"]) == ["CVE-2026-0001"]
    # arrives after the brief was built, before the click
    late = cve(db_session, "CVE-2026-0002", kev=True, kev_added=NOW.date())
    event(db_session, late, "kev_added", learned=NOW + timedelta(minutes=5))
    assert (await me.post("/api/brief/seen", json={"until": b["generated_at"]})).status_code == 204
    assert ids((await me.get("/api/brief")).json()["exploited"]) == ["CVE-2026-0002"]
    # an older tab cannot move the marker back, nor a wrong clock push it into the future
    await me.post("/api/brief/seen", json={"until": (NOW - timedelta(days=3)).isoformat()})
    assert me.user.brief_seen_at > NOW - timedelta(minutes=5)
    await me.post("/api/brief/seen", json={"until": "2099-01-01T00:00:00Z"})
    assert me.user.brief_seen_at < NOW + timedelta(hours=1)


async def test_brief_lists_a_much_covered_flaw_once(db_session):
    cve(db_session, "CVE-2026-0001")
    for n in range(3):
        story(db_session, n, ["CVE-2026-0001"], published=NOW - timedelta(hours=n + 1), title=f"take {n}")
    story(db_session, 9, published=NOW - timedelta(minutes=5), title="other")
    got = [(s["title"], s["coverage"]) for s in (await get(db_session, "/api/brief")).json()["stories"]]
    assert got == [("take 0", 3), ("other", 1)]


async def test_brief_email_settings(db_session, me):
    assert (await get(db_session, "/api/brief/email")).status_code == 401
    assert (await me.get("/api/brief/email")).json() == {"hour": None, "tz": "UTC", "available": False}
    r = await me.put("/api/brief/email", json={"hour": 7, "tz": "America/Toronto"})
    assert r.status_code == 200 and (me.user.brief_hour, me.user.brief_tz) == (7, "America/Toronto")
    for bad in ({"hour": 24, "tz": "UTC"}, {"hour": 7, "tz": "../etc/passwd"}, {"hour": 7}):
        assert (await me.put("/api/brief/email", json=bad)).status_code == 422
    assert (await me.put("/api/brief/email", json={"hour": None, "tz": "UTC"})).json()["hour"] is None


async def test_vendor_alert_setting(db_session, me):
    assert (await get(db_session, "/api/watchlist/alerts")).status_code == 401
    assert (await me.get("/api/watchlist/alerts")).json() == {"enabled": False, "available": False}
    assert (await me.put("/api/watchlist/alerts", json={"enabled": True})).json()["enabled"] is True
    assert me.user.vendor_alerts is True
    assert (await me.put("/api/watchlist/alerts", json={})).status_code == 422


def test_events_and_stories_are_stamped_when_written(db_session):
    """Not when the collector's transaction began: a brief read during its download would hide them."""
    began = db_session.scalar(select(func.now()))
    c = ms(db_session, 1)
    e = CveEvent(cve_id=c.cve_id, kind="kev_added", source="CISA KEV", occurred_at=NOW)
    db_session.add(e)
    s = Story(url="https://x.test/1", content_hash="h", source="S", title="t", published=NOW)
    db_session.add(s)
    db_session.flush()
    assert e.created_at > began and s.created_at > began


async def test_an_article_fetched_after_the_brief_was_read_is_still_news(db_session, me):
    me.user.brief_seen_at = NOW - timedelta(hours=1)
    db_session.add_all(
        Story(url=f"https://x.test/{n}", content_hash=str(n), source="S", title=f"t{n}", published=published, created_at=got)
        for n, published, got in (
            (1, NOW - timedelta(hours=2), NOW),
            (2, NOW - timedelta(days=9), NOW),  # a new feed's archive
            (3, NOW - timedelta(hours=2), NOW - timedelta(hours=2)),  # already in the brief that was read
        )
    )
    db_session.flush()
    assert [s["title"] for s in (await me.get("/api/brief")).json()["stories"]] == ["t1"]


async def test_follow_a_cve_and_unfollow(db_session, me, monkeypatch):
    cve(db_session, "CVE-2026-0001", cvss=9.8, kev=True, kev_due=NOW.date(), affected=["Citrix NetScaler"])
    cve(db_session, "CVE-2026-0002")
    path = "/api/watchlist/cves"
    assert (await get(db_session, path)).status_code == 401
    for _ in range(2):  # following twice is not an error
        assert (await me.put(f"{path}/CVE-2026-0001")).status_code == 204
    [row] = (await me.get(path)).json()
    assert (row["cve_id"], row["product"], row["kev_due"]) == ("CVE-2026-0001", "Citrix NetScaler", str(NOW.date()))
    for bad in ("CVE-2026-9999", "nonsense"):
        assert (await me.put(f"{path}/{bad}")).status_code == 404

    other = User(email="o@example.com", password_hash=hash_password("correct horse battery"), role="admin", is_active=True)
    db_session.add(other)
    db_session.flush()
    db_session.add(FollowedCve(user_id=other.id, cve_id="CVE-2026-0002"))
    db_session.flush()
    assert len((await me.get(path)).json()) == 1
    assert (await me.delete(f"{path}/CVE-2026-0002")).status_code == 204  # theirs stays
    assert db_session.get(FollowedCve, (other.id, "CVE-2026-0002")) is not None

    monkeypatch.setattr(routes_watch, "MAX_FOLLOWED_CVES", 1)
    assert (await me.put(f"{path}/CVE-2026-0001")).status_code == 204
    r = await me.put(f"{path}/CVE-2026-0002")
    assert (r.status_code, r.json()) == (409, {"error": "watchlist_full"})
    assert (await me.delete(f"{path}/CVE-2026-0001")).status_code == 204
    assert (await me.get(path)).json() == []


async def test_brief_reports_changes_to_followed_cves_once(db_session, me):
    hour = NOW - timedelta(hours=1)
    kev = ms(db_session, 1, kev=True, kev_added=NOW.date())
    event(db_session, kev, "kev_added", learned=hour)
    ms(db_session, 2)
    cve(db_session, "CVE-2026-0003")  # followed, nothing new
    cve(db_session, "CVE-2026-0004")
    # a fix arrives for two stored CVEs, one of them followed; a CVE that comes with its fix is no change
    for n in (2, 4, 5):
        upsert_cve(db_session, NormalizedCve(cve_id=f"CVE-2026-{n:04}", patch_available=True))
    db_session.flush()
    assert db_session.get(Cve, "CVE-2026-0005").patched_at is None
    await me.post("/api/watchlist", json={"vendor": "microsoft"})
    for n in (1, 2, 3, 5):
        assert (await me.put(f"/api/watchlist/cves/CVE-2026-{n:04}")).status_code == 204

    b = (await me.get("/api/brief")).json()
    assert ids(b["followed"]) == ["CVE-2026-0001", "CVE-2026-0002"]
    assert [[r["kind"] for r in i["reasons"]] for i in b["followed"]["items"]] == [["kev_added"], ["patched"]]
    # not repeated under the vendor or in the general sections
    assert ids(b["vendors"]) == ids(b["exploited"]) == []
    # the same fix reported again is not news
    first = db_session.get(Cve, "CVE-2026-0002").patched_at
    upsert_cve(db_session, NormalizedCve(cve_id="CVE-2026-0002", patch_available=True))
    assert db_session.get(Cve, "CVE-2026-0002").patched_at == first
