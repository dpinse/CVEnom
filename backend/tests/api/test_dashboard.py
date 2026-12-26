import asyncio
import gzip
import json
import threading
from contextlib import contextmanager
from datetime import UTC, datetime, timedelta

import fakeredis
import httpx
from sqlalchemy import select

from cvenom import live
from cvenom.api import create_app, dashboard, deps, routes_read
from cvenom.config import get_settings
from cvenom.models import Cve, Story, StoryCveLink, User

NOW = datetime.now(UTC)


def add_cve(db, n, **kw):
    db.add(Cve(cve_id=f"CVE-2026-{n:04}", published=NOW - timedelta(days=1), **{"cvss": 9.8, "summary": "s", **kw}))
    db.flush()


def add_story(db, n, source, cve):
    s = Story(url=f"https://x.test/{n}", content_hash=f"h{n}", source=source, title=f"t{n}", summary="",
              published=NOW - timedelta(hours=2))
    db.add(s)
    db.flush()
    db.add(StoryCveLink(story_id=s.id, cve_id=cve))
    db.flush()


def factory_for(db):
    @contextmanager
    def factory():
        yield db

    return factory


def app_for(db, server, user=None):
    app = create_app(get_settings(), redis=fakeredis.FakeAsyncRedis(server=server), session_factory=factory_for(db),
                     cache_paths={})
    app.dependency_overrides[deps.try_current_user] = lambda: (user, False)
    return httpx.AsyncClient(transport=httpx.ASGITransport(app), base_url="https://test")


def member(db):
    u = User(email="d@example.com", password_hash="x", role="member", is_active=True)
    db.add(u)
    db.flush()
    return u


def published(server):
    sub = fakeredis.FakeRedis(server=server).pubsub(ignore_subscribe_messages=True)
    sub.subscribe(live.CHANNEL)
    sub.get_message(timeout=1)

    def take():
        msg = sub.get_message(timeout=1)
        return json.loads(msg["data"]) if msg else None

    return take


async def test_cache_is_shared_but_never_across_audiences(db_session):
    add_cve(db_session, 1)
    add_story(db_session, 1, "ransomware.live", "CVE-2026-0001")
    server, user = fakeredis.FakeServer(), member(db_session)
    async with app_for(db_session, server, user) as signed_in, app_for(db_session, server) as guest:
        for path in ("/api/lanes?limit=100", "/api/stories/loud?limit=100"):
            mine = await signed_in.get(path)  # fills the cache first
            theirs = await guest.get(path)
            assert mine.headers["content-encoding"] == "gzip" and "content-encoding" not in theirs.headers
            assert "content-encoding" not in (await signed_in.get(path, headers={"Accept-Encoding": "identity"})).headers
        assert (await signed_in.get("/api/stories/loud?limit=100")).json()[0]["source"] == "ransomware.live"
        assert (await guest.get("/api/stories/loud?limit=100")).json() == []
        assert (await signed_in.get("/api/lanes?limit=100")).json()["LOUD"]["total"] == 1
        assert (await guest.get("/api/lanes?limit=100")).json()["LOUD"]["total"] == 0


async def test_cached_until_a_refresh_replaces_it(db_session):
    server, user = fakeredis.FakeServer(), member(db_session)
    async with app_for(db_session, server, user) as c:
        assert (await c.get("/api/summary")).json()["new_critical"] == 0
        add_cve(db_session, 1)
        assert (await c.get("/api/summary")).json()["new_critical"] == 0  # cached
        assert dashboard.refresh(factory_for(db_session), fakeredis.FakeRedis(server=server), ["lanes"], NOW)
        assert (await c.get("/api/summary")).json()["new_critical"] == 1


async def test_redis_down_still_answers(db_session, monkeypatch):
    add_cve(db_session, 1)
    server = fakeredis.FakeServer()
    server.connected = False
    async with app_for(db_session, server, member(db_session)) as c:
        assert (await c.get("/api/summary")).json()["new_critical"] == 1


def test_refresh_is_silent_when_nothing_a_page_shows_changed(db_session):
    server = fakeredis.FakeServer()
    redis, take = fakeredis.FakeRedis(server=server), published(server)
    factory = factory_for(db_session)
    assert dashboard.refresh(factory, redis, ["geo"], NOW) is True and take()["what"] == ["geo"]
    assert dashboard.refresh(factory, redis, ["geo"], NOW) is False and take() is None
    # A CVE may be on an open CVE page without being on the dashboard: still announced, nothing to push.
    assert dashboard.refresh(factory, redis, ["lanes"], NOW) is True
    first = take()
    assert dashboard.refresh(factory, redis, ["lanes"], NOW) is True
    again = take()
    assert again["seq"] == first["seq"] + 1
    assert all(b == {"changed": [], "data": {}} for r in again["dash"].values() for b in r.values())


def test_pushed_patch_rebuilds_the_new_lanes(db_session):
    for n in range(1, 6):
        add_cve(db_session, n)
    server = fakeredis.FakeServer()
    redis, take, factory = fakeredis.FakeRedis(server=server), published(server), factory_for(db_session)
    dashboard.refresh(factory, redis, ["lanes"], NOW)
    assert "lanes" not in take()["dash"]["7d"]["user"]["data"]  # no earlier version to patch

    def lanes():
        return json.loads(gzip.decompress(redis.get("cvenom:dash:lanes:7d:user")))

    old = lanes()
    db_session.get(Cve, "CVE-2026-0002").kev = True
    db_session.get(Cve, "CVE-2026-0002").kev_added = NOW.date()
    add_cve(db_session, 9)
    dashboard.refresh(factory, redis, ["lanes"], NOW)
    block = take()["dash"]["7d"]
    patch = block["user"]["data"]["lanes"]
    assert sorted(patch["items"]) == ["CVE-2026-0002", "CVE-2026-0009"]
    have = {i["cve_id"]: i for lane in old.values() for i in lane["items"]} | patch["items"]
    rebuilt = {
        name: {"total": lane["total"], "items": [{**have[i], "recent_story_count": n} for i, n in lane["rows"]]}
        for name, lane in patch["lanes"].items()
    }
    assert rebuilt == lanes() != old
    assert block["user"]["data"]["summary"]["new_kev"] == 1
    assert "lanes" in block["anon"]["changed"] and "lanes" not in block["anon"]["data"]


def test_drop_unchanged_keeps_only_what_the_transaction_wrote(db_session):
    old = NOW - timedelta(days=3)
    add_cve(db_session, 1, updated_at=old)
    db_session.add(Story(url="https://x.test/1", content_hash="h", source="s", title="t", summary="", published=NOW,
                         created_at=old))
    db_session.flush()
    assert live.drop_unchanged(db_session, ["geo", "lanes", "stories"]) == ["geo"]
    db_session.scalars(select(Cve)).one().cvss = 9.8  # the same value: no write
    db_session.flush()
    assert live.drop_unchanged(db_session, ["lanes"]) == []
    db_session.scalars(select(Cve)).one().cvss = 5.0
    db_session.flush()
    assert live.drop_unchanged(db_session, ["lanes", "stories"]) == ["lanes"]


async def test_burst_larger_than_the_pool_does_not_deadlock(monkeypatch):
    """Threads waiting for a connection must never keep its holder from giving it back."""
    pool = threading.BoundedSemaphore(15)

    @contextmanager
    def factory():
        if not pool.acquire(timeout=3):
            raise RuntimeError("pool timeout")
        try:
            yield None
        finally:
            pool.release()

    monkeypatch.setattr(routes_read, "cve_velocity", lambda *a, **k: {"series": [], "current": 0, "rising": False})
    app = create_app(get_settings().model_copy(update={"rate_anon_per_min": 10_000}),
                     redis=fakeredis.FakeAsyncRedis(), session_factory=factory, cache_paths={})
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app), base_url="https://test") as c:
        got = await asyncio.gather(*(c.get("/api/velocity") for _ in range(300)))
    assert {r.status_code for r in got} == {200}
