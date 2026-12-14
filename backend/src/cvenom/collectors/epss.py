"""FIRST EPSS collector (full current score set)."""

from __future__ import annotations

import logging
from datetime import datetime

from sqlalchemy import select

from cvenom.collectors import base
from cvenom.collectors.base import Collector, CollectorResult, http_get_json, register
from cvenom.models import Cve
from cvenom.schemas import NormalizedCve

log = logging.getLogger(__name__)

EPSS_URL = "https://api.first.org/data/v1/epss"
PAGE_SIZE = 10000
PAGE_DELAY = 1.0
# ~3x the real feed (~30 pages). Over it the run FAILS (scores kept from the last run) instead of
# fetching and holding pages without end for an upstream that never reports the last page.
MAX_PAGES = 100


async def _sleep(delay: float) -> None:
    # Resolved through base at call time so tests can patch either module.
    await base._sleep(delay)


def _score_date(pages: list) -> str | None:
    """The EPSS score date (records' ``date`` field) of the first dated record."""
    for page in pages:
        data = page.get("data") if isinstance(page, dict) else None
        for rec in data if isinstance(data, list) else []:
            if isinstance(rec, dict) and isinstance(rec.get("date"), str) and rec["date"]:
                return rec["date"]
    return None


@register
class EpssCollector(Collector):
    name = "epss"
    cadence_seconds = 7200
    # Updates existing CVE rows only; never creates new ones.
    enrich_only = True

    @classmethod
    def prepare(cls, session, state: dict) -> None:
        """The ids of the CVEs we track: EPSS only updates those, so fetch keeps only their rows
        instead of the whole feed (~400k). Not persisted: fetch pops it."""
        state["tracked_ids"] = list(session.scalars(select(Cve.cve_id)))

    async def fetch(self, since: datetime | None = None) -> list[dict]:
        tracked = self.state.pop("tracked_ids", None)
        tracked = set(tracked) if tracked is not None else None  # None: keep every row (no prepare)
        self._score_date = None
        pages: list[dict] = []
        offset = 0
        while True:
            if pages:
                await _sleep(PAGE_DELAY)
            page = await http_get_json(EPSS_URL, params={"limit": PAGE_SIZE, "offset": offset})
            if not pages:
                score_date = self._score_date = _score_date([page])
                if (
                    score_date is not None
                    and score_date == self.state.get("score_date")
                    and self.state.get("cve_count") == self.state.get("last_cve_count")
                ):
                    # EPSS publishes once a day: same score date and no CVE rows
                    # created since our last run, so nothing new to apply.
                    log.info("epss: score date %s and cve count unchanged; skipping download", score_date)
                    return []
            data = page.get("data") or []
            if tracked is not None and isinstance(data, list):
                # Drop untracked rows now, page by page: holding the whole feed is what costs memory.
                page = {**page, "data": [r for r in data if isinstance(r, dict) and r.get("cve") in tracked]}
            pages.append(page)
            if not data:
                break
            offset += len(data)
            if offset >= int(page.get("total") or 0):
                break
            if len(pages) >= MAX_PAGES:
                raise RuntimeError(f"epss: more than MAX_PAGES={MAX_PAGES} pages; run failed")
        return pages

    def normalize(self, raw: list[dict]) -> CollectorResult:
        cves: list[NormalizedCve] = []
        for page in raw:
            data = page.get("data") if isinstance(page, dict) else None
            for rec in data if isinstance(data, list) else []:
                # ALL per-record field access stays inside the try (poison record).
                cve_id = None
                try:
                    cve_id = rec.get("cve")
                    if not cve_id:
                        log.warning("epss: skipping record without cve id")
                        continue
                    cves.append(
                        NormalizedCve(
                            cve_id=cve_id,
                            epss=float(rec["epss"]),
                            epss_percentile=float(rec["percentile"]),
                        )
                    )
                except (AttributeError, KeyError, TypeError, ValueError):  # incl. ValidationError
                    log.warning("epss: skipping malformed record %r", cve_id)
        # From fetch's unfiltered first page: filtering may have left no dated record in raw.
        score_date = getattr(self, "_score_date", None) or _score_date(raw)
        if score_date is not None:
            self.state["score_date"] = score_date
            self.state["last_cve_count"] = self.state.get("cve_count")
        return CollectorResult(cves=cves)
