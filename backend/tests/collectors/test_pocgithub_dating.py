from datetime import UTC, datetime

import httpx
import pytest
import respx

from cvenom.collectors import base, pocgithub
from cvenom.collectors.pocgithub import PocInGithubCollector
from cvenom.models import Cve, CveEvent

GH = "PoC-in-GitHub"


@pytest.fixture(autouse=True)
def no_sleep(monkeypatch):
    async def fake(delay):
        pass

    monkeypatch.setattr(base, "_sleep", fake)


def _url(cve_id: str) -> str:
    return pocgithub.CVE_JSON_URL.format(year=cve_id[4:8], cve=cve_id)


def test_prepare_queues_listed_cves_without_a_timeline_entry(db_session):
    link = [{"url": "https://github.com/a/b", "source": GH}]
    published = datetime(2026, 12, 8, tzinfo=UTC)
    for cve_id, pocs, pub in [("CVE-2026-0001", link, published), ("CVE-2026-0002", link, published),
                              ("CVE-2026-0003", [], published),
                              ("CVE-2026-0004", link, None)]:  # not yet published by NVD: waits
        db_session.add(Cve(cve_id=cve_id, kev=False, poc_badge=bool(pocs), affected=[], summary="", pocs=pocs,
                           published=pub))
    db_session.flush()
    db_session.add(CveEvent(cve_id="CVE-2026-0002", kind="poc_published", source="Metasploit",
                            occurred_at=datetime(2026, 1, 1, tzinfo=UTC), detail={}))
    db_session.flush()
    state: dict = {}
    PocInGithubCollector.prepare(db_session, state)
    assert state["date_ids"] == ["CVE-2026-0001"]  # 0002 has an entry, 0003 no GitHub links
    assert state["date_published"] == {"CVE-2026-0001": datetime(2026, 12, 8, tzinfo=UTC)}


@respx.mock
async def test_dating_uses_the_earliest_repo_skips_404_and_stops_on_errors():
    respx.get(_url("CVE-2026-0001")).respond(json=[
        {"html_url": "https://github.com/late/x", "created_at": "2026-12-09T04:36:22Z"},
        {"html_url": "https://github.com/first/y", "created_at": "2026-12-08T16:29:21Z"},
        {"html_url": "https://github.com/bad/z", "created_at": "not-a-date"},
    ])
    respx.get(_url("CVE-2026-0002")).respond(404)
    respx.get(_url("CVE-2026-0003")).respond(500)
    respx.get(_url("CVE-2026-0004")).respond(json=[])
    c = PocInGithubCollector(state={"date_ids": [f"CVE-2026-000{i}" for i in range(1, 5)]})
    await c._date_events()
    [ev] = c._dated
    assert (ev.cve_id, ev.occurred_at, ev.detail["url"]) == (
        "CVE-2026-0001", datetime(2026, 12, 8, 16, 29, 21, tzinfo=UTC), "https://github.com/first/y")
    assert ev.detail["title"] == "2 public PoC repo(s) on GitHub"
    assert c.state["date_after"] == "CVE-2026-0002"  # 404 passed; the 500 stops here, retried next run
    assert "date_ids" not in c.state


def test_dated_events_survive_an_unchanged_readme():
    c = PocInGithubCollector()
    c._dated = ["sentinel"]
    assert c.normalize(None).cve_events == ["sentinel"]


@respx.mock
async def test_dating_ignores_repos_far_older_than_the_cve():
    # CVE-2026-142748: a Sentinel content repo from April, reused for the CVE published 2026-12-08.
    respx.get(_url("CVE-2026-0001")).respond(json=[
        {"html_url": "https://github.com/reused/sentinel", "created_at": "2026-04-18T13:51:47Z"},
        {"html_url": "https://github.com/early/poc", "created_at": "2026-11-20T00:00:00Z"},  # within 30 days
        {"html_url": "https://github.com/late/x", "created_at": "2026-12-09T04:36:22Z"},
    ])
    respx.get(_url("CVE-2026-0002")).respond(json=[
        {"html_url": "https://github.com/reused/only", "created_at": "2025-01-01T00:00:00Z"},
    ])
    published = datetime(2026, 12, 8, tzinfo=UTC)
    c = PocInGithubCollector(state={
        "date_ids": ["CVE-2026-0001", "CVE-2026-0002"],
        "date_published": {"CVE-2026-0001": published, "CVE-2026-0002": published},
    })
    await c._date_events()
    [ev] = c._dated  # 0002 has only an implausible repo: no entry rather than a wrong date
    assert (ev.occurred_at, ev.detail["url"]) == (datetime(2026, 11, 20, tzinfo=UTC), "https://github.com/early/poc")
    assert ev.detail["title"] == "3 public PoC repo(s) on GitHub"
    assert "date_published" not in c.state  # never persisted
