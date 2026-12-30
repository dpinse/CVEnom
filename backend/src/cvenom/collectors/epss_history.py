"""EPSS over time, from FIRST's dated score files (one file per day with every scored CVE).

The first run loads everything FIRST has: one file per week, then daily for the last DAILY_DAYS.
Later runs load each new day. Only changes are kept: a CVE gets a point when its score moved by at least MIN_CHANGE since its last point.
"""

from __future__ import annotations

import logging
import re
import zlib
from datetime import UTC, date, datetime, timedelta

import httpx
from sqlalchemy import select
from sqlalchemy.dialects.postgresql import distinct_on

from cvenom.collectors import base
from cvenom.collectors.base import Collector, CollectorResult, http_get_conditional, register
from cvenom.models import Cve, EpssPoint

log = logging.getLogger(__name__)

FILE_URL = "https://epss.empiricalsecurity.com/epss_scores-{day}.csv.gz"
FIRST_FILE = date(2021, 4, 14)
DAILY_DAYS = 60
MIN_CHANGE = 0.001  # a tenth of a percentage point: smaller moves would not show on the chart
MAX_CSV_BYTES = 200_000_000  # the real file is ~12 MB unpacked
REQUEST_DELAY = 0.5
_MODEL = re.compile(r"#model_version:([\w.-]{1,32}),", re.ASCII)


def _today() -> date:
    return datetime.now(UTC).date()


def _step(day: date, today: date) -> timedelta:
    return timedelta(days=7 if (today - day).days > DAILY_DAYS else 1)


def due_days(last: date | None, today: date) -> list[date]:
    """The days after ``last`` (None: from the first file), oldest first: weekly while far behind."""
    days: list[date] = []
    day = FIRST_FILE if last is None else last + _step(last, today)
    while day <= today:
        days.append(day)
        day += _step(day, today)
    return days


def parse_scores(body: bytes, tracked: set[str]) -> tuple[str | None, dict[str, float]]:
    """(model version, score per tracked CVE) of one day's file."""
    unpacker = zlib.decompressobj(wbits=31)  # gzip
    text = unpacker.decompress(body, MAX_CSV_BYTES)
    if unpacker.unconsumed_tail or not unpacker.eof:
        raise ValueError("EPSS file is truncated or too large")
    lines = text.decode("utf-8", "replace").splitlines()
    model = _MODEL.match(lines[0]) if lines else None
    scores: dict[str, float] = {}
    for line in lines:
        cve_id, _, rest = line.partition(",")
        if cve_id in tracked:
            try:
                score = float(rest.partition(",")[0])
            except ValueError:
                continue
            if 0 <= score <= 1:
                scores[cve_id] = score
    return model and model[1], scores


@register
class EpssHistoryCollector(Collector):
    name = "epss_history"
    cadence_seconds = 21600
    enrich_only = True

    @classmethod
    def prepare(cls, session, state: dict) -> None:
        """Not persisted: fetch pops both."""
        state["tracked_ids"] = list(session.scalars(select(Cve.cve_id)))
        state["last_scores"] = dict(session.execute(
            select(EpssPoint.cve_id, EpssPoint.score)
            .ext(distinct_on(EpssPoint.cve_id)).order_by(EpssPoint.cve_id, EpssPoint.day.desc())
        ).all())

    async def fetch(self) -> list[tuple[str, date, float]]:
        tracked = set(self.state.pop("tracked_ids", None) or [])
        scores = self.state.pop("last_scores", None) or {}
        last = self.state.get("last_day")
        points: list[tuple[str, date, float]] = []
        for i, day in enumerate(due_days(date.fromisoformat(last) if last else None, _today())):
            if i:
                await base._sleep(REQUEST_DELAY)
            try:
                _, body, _ = await http_get_conditional(FILE_URL.format(day=day), timeout=60)
            except httpx.HTTPStatusError as exc:
                if exc.response.status_code not in (403, 404):
                    if not points:
                        raise
                    log.warning("%s: stopped at %s: HTTP %s", self.name, day, exc.response.status_code)
                    break  # keep what we have; the next run goes on from last_day
                # No file for that day. A later one moves last_day past it; today's is retried.
                log.info("%s: no file for %s", self.name, day)
                continue
            except httpx.TransportError as exc:
                if not points:
                    raise
                log.warning("%s: stopped at %s: %s", self.name, day, type(exc).__name__)
                break
            model, today = parse_scores(body, tracked)
            for cve_id, score in today.items():
                prior = scores.get(cve_id)
                # rounded: 0.012 - 0.011 is a hair under 0.001 in floating point
                if prior is None or round(abs(score - prior), 6) >= MIN_CHANGE:
                    scores[cve_id] = score
                    points.append((cve_id, day, score))
            # The files name their model only since 2022: the ones before share one entry.
            self.state.setdefault("models", {}).setdefault(model or "unnamed", day.isoformat())
            self.state["last_day"] = day.isoformat()
        return points

    def normalize(self, raw: list[tuple[str, date, float]]) -> CollectorResult:
        return CollectorResult(epss_points=raw)
