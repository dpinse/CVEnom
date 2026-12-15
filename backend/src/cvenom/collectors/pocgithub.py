"""PoC-in-GitHub (nomi-sec): public proof-of-concept repositories per CVE.

One conditional GET of the repository README, which lists every CVE with its PoC repos.
Enrich-only: it flags CVEs we already track and never stub-creates one.
"""

from __future__ import annotations

import logging
import re
from datetime import UTC, datetime, timedelta

import httpx
from sqlalchemy import exists, select

from cvenom.collectors import base
from cvenom.collectors.base import (
    Collector,
    CollectorResult,
    http_get_conditional,
    http_get_json,
    next_batch,
    register,
)
from cvenom.models import Cve, CveEvent
from cvenom.schemas import NormalizedCve, NormalizedCveEvent

log = logging.getLogger(__name__)

README_URL = "https://raw.githubusercontent.com/nomi-sec/PoC-in-GitHub/master/README.md"
SOURCE = "PoC-in-GitHub"
MIN_CVES = 1000  # far fewer means a truncated or reformatted README, not a real change
# Per-CVE repo list with creation dates: dates the "Public exploit released" entry for CVEs that
# were listed before we started watching (the first run records them without an event).
CVE_JSON_URL = "https://raw.githubusercontent.com/nomi-sec/PoC-in-GitHub/master/{year}/{cve}.json"
DATE_BATCH = 1000
DATE_DELAY = 0.1
# A repo's created_at is when the repository was made, not when the PoC went in: an older repo
# later reused for the CVE (a detection-content collection, a renamed project) would date the
# exploit months before the CVE existed. Real PoCs can precede NVD publication, but not by this much.
PRE_PUBLICATION_GRACE = timedelta(days=30)
# A CVE listed upstream before we track it never gets a live event (unknown rows are dropped, but it
# joins the seen-set), and the id-ordered backlog can take days to reach it: date recent ones first.
RECENT_WINDOW = timedelta(days=30)
RECENT_BATCH = 200
_HEADING = re.compile(r"^### (CVE-\d{4}-\d{4,7})\b", re.ASCII)
_REPO = re.compile(r"^- \[([\w.-]+/[\w.-]+)\]\((https://github\.com/[\w.-]+/[\w.-]+)\)", re.ASCII)


def parse_readme(text: str) -> dict[str, list[str]]:
    """CVE id -> PoC repo URLs. Repos named like "NotCVE-..." are placeholders, not PoCs."""
    out: dict[str, list[str]] = {}
    current: str | None = None
    for line in text.splitlines():
        heading = _HEADING.match(line)
        if heading:
            current = heading.group(1)
            continue
        repo = _REPO.match(line) if current else None
        if repo and "notcve" not in repo.group(1).lower():
            out.setdefault(current, []).append(repo.group(2))
    return {cve: urls for cve, urls in out.items() if urls}


@register
class PocInGithubCollector(Collector):
    name = "poc_github"
    cadence_seconds = 21600
    enrich_only = True
    _etag: str | None = None

    @classmethod
    def prepare(cls, session, state: dict) -> None:
        """Queue tracked CVEs with PoC-in-GitHub links but no "Public exploit released" entry.

        Only CVEs with a publication date (from NVD): dating needs it to reject repos far older
        than the CVE. The others wait until NVD has them.
        """
        after = state.get("date_after") if isinstance(state.get("date_after"), str) else ""
        stmt = select(Cve.cve_id).where(
            Cve.pocs.contains([{"source": SOURCE}]),
            Cve.published.is_not(None),
            ~exists().where(CveEvent.cve_id == Cve.cve_id, CveEvent.kind == "poc_published"),
        )
        recent = list(session.scalars(
            stmt.where(Cve.published >= datetime.now(UTC) - RECENT_WINDOW)
            .order_by(Cve.published.desc(), Cve.cve_id).limit(RECENT_BATCH)
        ))
        backlog = stmt.where(Cve.cve_id.not_in(recent)) if recent else stmt
        ids = recent + next_batch(session, backlog, Cve.cve_id, after, DATE_BATCH)
        state["date_recent"] = recent
        state["date_ids"] = ids
        state["date_published"] = dict(
            session.execute(select(Cve.cve_id, Cve.published).where(Cve.cve_id.in_(ids))).all()
        ) if ids else {}

    async def _date_events(self) -> None:
        """Earliest repo per queued CVE from its PoC-in-GitHub JSON, as a dated event."""
        self._dated: list[NormalizedCveEvent] = []
        published = self.state.pop("date_published", None) or {}  # not persisted either
        recent = set(self.state.pop("date_recent", None) or [])  # outside the backlog cursor
        for cve_id in self.state.pop("date_ids", None) or []:  # not persisted: queued each run
            await base._sleep(DATE_DELAY)
            try:
                repos = await http_get_json(CVE_JSON_URL.format(year=cve_id[4:8], cve=cve_id), retries=1)
            except httpx.HTTPStatusError as exc:
                if exc.response.status_code != 404:
                    log.warning("%s: dating stopped at %s: HTTP %s", self.name, cve_id, exc.response.status_code)
                    return
                repos = []  # no longer listed upstream: nothing to date
            except Exception as exc:  # network trouble: resume here next run, never fail the run
                log.warning("%s: dating stopped at %s: %s", self.name, cve_id, type(exc).__name__)
                return
            if cve_id not in recent:
                self.state["date_after"] = cve_id
            dated = []
            for r in repos if isinstance(repos, list) else []:
                try:
                    dated.append((datetime.fromisoformat(r["created_at"].replace("Z", "+00:00")), r["html_url"]))
                except (KeyError, TypeError, AttributeError, ValueError):
                    continue
            floor = published[cve_id] - PRE_PUBLICATION_GRACE if published.get(cve_id) else None
            plausible = [d for d in dated if floor is None or d[0] >= floor]
            if not plausible:
                # Only repos far older than the CVE: no entry rather than a wrong date.
                continue
            first, url = min(plausible)
            try:
                self._dated.append(NormalizedCveEvent(
                    cve_id=cve_id, kind="poc_published", occurred_at=first, source=SOURCE,
                    detail={"url": url, "title": f"{len(dated)} public PoC repo(s) on GitHub"},
                ))
            except ValueError as exc:  # pydantic: a bad url/date drops this event only
                log.warning("%s: skipping dated event for %s: %s", self.name, cve_id, exc)

    async def fetch(self) -> bytes | None:
        status, body, headers = await http_get_conditional(
            README_URL, etag=self.state.get("etag"), max_bytes=40_000_000, timeout=60
        )
        self._etag = headers.get("etag")
        await self._date_events()
        return None if status == 304 else body

    def normalize(self, raw: bytes | None) -> CollectorResult:
        dated = getattr(self, "_dated", [])
        if raw is None:
            return CollectorResult(cve_events=dated)
        repos = parse_readme(raw.decode("utf-8", "replace"))
        if len(repos) < MIN_CVES:
            raise ValueError(f"{self.name}: only {len(repos)} CVEs parsed")
        # Seen-set: the first run baselines silently (no timeline event for ~all CVEs at "now");
        # afterwards a CVE new to the list gets a poc_published event.
        prior = self.state.get("seen")
        baselined = isinstance(prior, list)
        seen = set(prior) if baselined else set()
        now = datetime.now(UTC)
        events = [
            NormalizedCveEvent(
                cve_id=cve, kind="poc_published", occurred_at=now, source=SOURCE,
                detail={"url": repos[cve][0], "title": f"{len(repos[cve])} public PoC repo(s) on GitHub"},
            )
            for cve in sorted(set(repos) - seen)
        ] if baselined else []
        self.state["seen"] = sorted(seen | set(repos))
        if self._etag:
            self.state["etag"] = self._etag
        # pocs: NormalizedCve keeps the first 10 valid links per source and drops invalid ones.
        return CollectorResult(
            cves=[
                NormalizedCve(cve_id=cve, poc_badge=True, pocs=[{"url": u, "source": SOURCE} for u in urls])
                for cve, urls in repos.items()
            ],
            cve_events=events + dated,
            # Listed before, gone now: the repos were removed upstream (often fake "PoCs" taken down).
            pocs_gone={SOURCE: sorted(seen - set(repos))} if baselined else {},
        )
