"""Indicators, threat actors and advisories: ingest pipeline and read API."""

import uuid
from datetime import UTC, datetime, timedelta

from sqlalchemy import select

from cvenom.actors import ActorMatcher
from cvenom.collectors.base import CollectorResult
from cvenom.models import Indicator, Story, StoryActorLink
from cvenom.pipeline import ingest, purge_old_indicators
from cvenom.schemas import NormalizedActor, NormalizedIndicator, NormalizedStory
from tests.api.test_read_api import (  # noqa: F401
    bearer, client, cve, make_app, mk_user, secrets_key,
)

NOW = datetime.now(UTC)
APT28 = "5b4ee3ea-eee3-4c8e-8323-85ae32658754"
LAZARUS = "68391641-859f-4a9a-9a1e-3e5cf71ec376"


async def get(db, url, headers=None, **app_kw):
    async with client(make_app(db, **app_kw)) as c:
        return await c.get(url, headers=headers)


def ind(kind, value, source="s", seen=NOW, **kw):
    return NormalizedIndicator(source=source, type=kind, value=value, first_seen=seen, last_seen=seen, **kw)


def actors():
    return [
        NormalizedActor(id=APT28, name="APT28", aliases=["Fancy Bear", "Sofacy", "Snake"], country="RU"),
        NormalizedActor(id=LAZARUS, name="Lazarus Group", aliases=["HIDDEN COBRA"], country="KP"),
    ]


def news(n, text, cves=(), source="News", published=None):
    return NormalizedStory(
        url=f"https://news.test/{n}", source=source, title=text, summary="body",
        published=published or NOW - timedelta(hours=1), cve_ids=list(cves),
    )


# --- pipeline -------------------------------------------------------------------

def test_indicator_upsert_merges_seen_window_and_purges(db_session):
    old, new = NOW - timedelta(days=10), NOW - timedelta(days=1)
    ingest(db_session, CollectorResult(indicators=[ind("ip", "8.8.8.8", seen=new, malware="A")]))
    ingest(db_session, CollectorResult(indicators=[ind("ip", "8.8.8.8", seen=old, tags=["t"])]))
    [row] = db_session.scalars(select(Indicator)).all()
    assert (row.first_seen, row.last_seen, row.malware, row.tags) == (old, new, "A", ["t"])
    assert purge_old_indicators(db_session, NOW, days=5) == 0
    assert purge_old_indicators(db_session, NOW, days=0) == 1


def test_actor_sync_links_existing_and_new_stories(db_session):
    ingest(db_session, CollectorResult(stories=[news(1, "Fancy Bear hits CVE-2026-0001", ["CVE-2026-0001"])]))
    ingest(db_session, CollectorResult(actors=actors()))  # catalog arrives later: relinks
    ingest(db_session, CollectorResult(stories=[
        news(2, "Lazarus Group and APT28 seen together"),
        news(3, "a snake in the grass, Snake malware, sofacy lower-case"),  # skipped aliases
    ]))
    links = {(s, str(a)) for s, a in db_session.execute(
        select(Story.url, StoryActorLink.actor_id).join(Story, Story.id == StoryActorLink.story_id))}
    assert links == {
        ("https://news.test/1", APT28), ("https://news.test/2", APT28), ("https://news.test/2", LAZARUS),
    }


def test_matcher_drops_ambiguous_and_short_names():
    a, b = uuid.uuid4(), uuid.uuid4()
    m = ActorMatcher([(a, "Turla", ["Venomous Bear", "Uroburos"]), (b, "Other", ["Uroburos", "TA1"])])
    assert m.find("Turla and Venomous Bear") == {a}
    assert m.find("Uroburos TA1 turla Turla-x") == set()


# --- indicators API ------------------------------------------------------------

async def test_indicators_require_sign_in(db_session):
    assert (await get(db_session, "/api/indicators")).status_code == 401


async def test_indicator_lookup_by_kind(db_session):
    ingest(db_session, CollectorResult(indicators=[
        ind("ip", "8.8.8.8", source="feodo", malware="QakBot"),
        ind("cidr", "1.10.16.0/20", source="spamhaus_drop"),
        ind("url", "http://evil.example.com/x", source="urlhaus"),
        ind("domain", "cdn.evil.example.com", source="threatfox"),
        ind("sha256", "a" * 64, source="malwarebazaar", malware="Mirai"),
    ]))
    h, _ = bearer(db_session, mk_user(db_session))

    async def q(text):
        r = await get(db_session, "/api/indicators", headers=h) if text is None else \
            await get(db_session, f"/api/indicators?q={text}", headers=h)
        assert r.status_code == 200, r.text
        b = r.json()
        return b["query_kind"], sorted(i["value"] for i in b["items"])

    assert await q("1.10.20.7") == ("ip", ["1.10.16.0/20"])  # inside the DROP range
    assert await q("8.8.8.8") == ("ip", ["8.8.8.8"])
    assert await q("evil.example.com") == ("domain", ["cdn.evil.example.com", "http://evil.example.com/x"])
    assert await q("A" * 64) == ("hash", ["a" * 64])
    assert await q("http://evil.example.com/x") == ("url", ["http://evil.example.com/x"])
    assert await q("mira") == ("text", ["a" * 64])
    assert await q("1.10.0.0/16") == ("cidr", ["1.10.16.0/20"])
    kind, items = await q(None)
    assert kind == "none" and len(items) == 5
    b = (await get(db_session, "/api/indicators?type=ip", headers=h)).json()
    assert [i["value"] for i in b["items"]] == ["8.8.8.8"] and b["sources"]["feodo"] == 1
    b = (await get(db_session, "/api/indicators?source=feodo,urlhaus", headers=h)).json()
    assert sorted(i["source"] for i in b["items"]) == ["feodo", "urlhaus"]


# --- actors API ------------------------------------------------------------------

async def test_actor_list_detail_and_cve_chips(db_session):
    cve(db_session, "CVE-2026-0001", kev=True, cvss=9.8)
    ingest(db_session, CollectorResult(actors=actors()))
    ingest(db_session, CollectorResult(stories=[
        news(1, "APT28 exploits CVE-2026-0001", ["CVE-2026-0001"]),
        news(2, "Fancy Bear again"),
    ]))
    lst = (await get(db_session, "/api/actors")).json()
    assert [(a["name"], a["story_count"]) for a in lst["items"]] == [("APT28", 2)]
    assert lst["total"] == 1  # active-only by default
    everyone = (await get(db_session, "/api/actors?active=false&q=cobra")).json()
    assert [a["name"] for a in everyone["items"]] == ["Lazarus Group"]
    d = (await get(db_session, f"/api/actors/{APT28}")).json()
    assert d["country"] == "RU" and len(d["stories"]) == 2
    assert d["cves"] == [{"cve_id": "CVE-2026-0001", "cvss": 9.8, "kev": True,
                          "epss_percentile": None, "stories": 1}]
    assert (await get(db_session, "/api/actors/not-a-uuid")).status_code == 404
    detail = (await get(db_session, "/api/cves/CVE-2026-0001")).json()
    assert detail["actors"] == [{"id": APT28, "name": "APT28", "country": "RU"}]


# --- advisories ---------------------------------------------------------------------

async def test_advisories_link_cves_but_are_not_news(db_session):
    cve(db_session, "CVE-2026-0002", published=NOW - timedelta(days=1))
    ingest(db_session, CollectorResult(stories=[
        news(1, "lib: open redirect", ["CVE-2026-0002"], source="GitHub Advisories"),
    ]))
    detail = (await get(db_session, "/api/cves/CVE-2026-0002")).json()
    assert [s["source"] for s in detail["stories"]] == ["GitHub Advisories"]
    assert detail["recent_story_count"] == 0
    loud = (await get(db_session, "/api/stories/loud")).json()
    assert loud == []
    assert (await get(db_session, "/api/stories?kind=news")).json()["total"] == 0
    adv = (await get(db_session, "/api/stories?kind=advisory")).json()
    assert [i["cve_ids"] for i in adv["items"]] == [["CVE-2026-0002"]]
