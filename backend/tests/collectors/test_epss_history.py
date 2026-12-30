import gzip
from datetime import date, timedelta

import httpx
import pytest
import respx

from cvenom.collectors import base, epss_history
from cvenom.collectors.base import CollectorResult
from cvenom.collectors.epss_history import FILE_URL, EpssHistoryCollector, due_days, parse_scores
from cvenom.models import Cve, EpssPoint
from cvenom.pipeline import ingest

TODAY = date(2026, 12, 29)


def _file(model="v1", **scores):
    rows = "".join(f"{c.replace('_', '-')},{s},0.5\n" for c, s in scores.items())
    return gzip.compress(f"#model_version:{model},score_date:x\ncve,epss,percentile\n{rows}".encode())


@pytest.fixture(autouse=True)
def fixed(monkeypatch):
    async def no_sleep(delay):
        pass

    monkeypatch.setattr(base, "_sleep", no_sleep)
    monkeypatch.setattr(epss_history, "_today", lambda: TODAY)


def test_due_days_weekly_while_far_behind_then_daily():
    first = due_days(None, TODAY)
    assert (first[0], first[1], first[-1]) == (date(2021, 4, 14), date(2021, 4, 21), TODAY)
    assert first[-55:] == [TODAY - timedelta(days=i) for i in range(54, -1, -1)]
    assert due_days(first[100], TODAY) == first[101:]  # an interrupted first run goes on alike
    assert due_days(TODAY - timedelta(days=2), TODAY) == [TODAY - timedelta(days=1), TODAY]
    assert due_days(TODAY, TODAY) == []


def test_parse_skips_untracked_and_bad_rows():
    body = _file(CVE_2026_0001="0.5", CVE_2026_0002="0.1", CVE_2026_0003="x", CVE_2026_0004="7")
    tracked = {"CVE-2026-0001", "CVE-2026-0003", "CVE-2026-0004"}
    assert parse_scores(body, tracked) == ("v1", {"CVE-2026-0001": 0.5})
    with pytest.raises(ValueError, match="truncated"):
        parse_scores(body[:-20], tracked)


def _run(last_day, last_scores, files):
    for day, response in files.items():
        respx.get(FILE_URL.format(day=day)).mock(return_value=response)
    return EpssHistoryCollector(state={
        "last_day": last_day, "tracked_ids": ["CVE-2026-0001"], "last_scores": last_scores,
        "models": {"v1": "2026-01-01"},
    })


@respx.mock
async def test_keeps_changes_only_and_notes_a_new_model():
    c = _run("2026-12-26", {"CVE-2026-0001": 0.011}, {
        "2026-12-27": httpx.Response(200, content=_file(CVE_2026_0001="0.0115")),  # too small a move
        "2026-12-28": httpx.Response(200, content=_file(CVE_2026_0001="0.012")),  # adds up to enough
        "2026-12-29": httpx.Response(200, content=_file("v2", CVE_2026_0001="0.4")),
    })
    res = await c.run()
    assert res.epss_points == [
        ("CVE-2026-0001", date(2026, 12, 28), 0.012), ("CVE-2026-0001", TODAY, 0.4)]
    assert c.state == {"last_day": "2026-12-29", "models": {"v1": "2026-01-01", "v2": "2026-12-29"}}


@respx.mock
async def test_a_missing_day_is_passed_over_and_todays_is_retried():
    c = _run("2026-12-26", {}, {
        "2026-12-27": httpx.Response(403),
        "2026-12-28": httpx.Response(200, content=_file(CVE_2026_0001="0.2")),
        "2026-12-29": httpx.Response(403),
    })
    assert (await c.run()).epss_points == [("CVE-2026-0001", date(2026, 12, 28), 0.2)]
    assert c.state["last_day"] == "2026-12-28" and c.last_error is None


@respx.mock
@pytest.mark.parametrize("failure", [{"return_value": httpx.Response(500)}, {"side_effect": httpx.ConnectError("x")}])
async def test_an_error_midway_keeps_what_was_loaded(failure):
    c = _run("2026-12-26", {}, {"2026-12-27": httpx.Response(200, content=_file(CVE_2026_0001="0.2"))})
    respx.get(FILE_URL.format(day="2026-12-28")).mock(**failure)
    assert (await c.run()).epss_points == [("CVE-2026-0001", date(2026, 12, 27), 0.2)]
    assert c.state["last_day"] == "2026-12-27" and c.last_error is None


def test_points_are_stored_once_and_feed_the_next_run(db_session):
    db_session.add(Cve(cve_id="CVE-2026-0001"))
    db_session.flush()
    points = [("CVE-2026-0001", TODAY - timedelta(days=1), 0.1), ("CVE-2026-0001", TODAY, 0.2)]
    for _ in range(2):
        ingest(db_session, CollectorResult(epss_points=points), enrich_only=True, collector="epss_history")
    assert db_session.query(EpssPoint).count() == 2
    state = {}
    EpssHistoryCollector.prepare(db_session, state)
    assert state == {"tracked_ids": ["CVE-2026-0001"], "last_scores": {"CVE-2026-0001": 0.2}}
