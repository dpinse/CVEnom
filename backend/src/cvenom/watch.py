"""Per-user vendor watchlist and the daily brief built on it."""

from __future__ import annotations

from collections import Counter
from datetime import datetime, timedelta

from sqlalchemy import and_, false, func, not_, or_, select, true

from cvenom.models import Cve, CveEvent, Story, User, WatchItem
from cvenom.readmodels import (
    _story_dicts,
    exploited_since,
    kev_due_within,
    poc_since,
    priority_order,
)
from cvenom.vendors import vendor_pred

WATCH_DAYS = 30
FIRST_BRIEF = timedelta(hours=24)
MAX_BRIEF = timedelta(days=14)
# Old records (a backfill, a late KEV import) are not news: what happened must itself be recent.
RECENT = timedelta(days=30)
HIGH_CVSS = 7.0
VENDOR_LIMIT = 20
SECTION_LIMIT = 6
STORY_LIMIT = 8
_STORY_SCAN = 500


def watch_items(session, user: User | None) -> list[WatchItem]:
    if user is None:
        return []
    return list(session.scalars(
        select(WatchItem).where(WatchItem.user_id == user.id).order_by(func.lower(WatchItem.label), WatchItem.id)
    ))


def watched(items: list[WatchItem]):
    """CVEs matching any followed vendor or product; nothing when the list is empty."""
    if not items:
        return false()
    whole = [i.vendor for i in items if not i.product]
    preds = [Cve.vendor_keys.overlap(whole)] if whole else []
    return or_(*preds, *(vendor_pred(i.vendor, i.product) for i in items if i.product))


def watch_counts(session, item: WatchItem, now: datetime) -> dict:
    """Same predicates as the Threats filters each count links to."""
    row = session.execute(
        select(
            func.count().filter(exploited_since(now, WATCH_DAYS)).label("exploited"),
            func.count().filter(poc_since(now, WATCH_DAYS)).label("exploits"),
            func.count().filter(Cve.published >= now - timedelta(days=WATCH_DAYS)).label("new"),
            func.count().filter(kev_due_within(now)).label("due"),
        ).select_from(Cve).where(vendor_pred(item.vendor, item.product))
    ).one()
    return dict(row._mapping)


def brief_since(user: User | None, now: datetime, *, email: bool = False) -> datetime:
    """The email also starts after the previous one, or unread changes would repeat every morning."""
    marks = [user.brief_seen_at, user.brief_emailed_at if email else None] if user is not None else []
    known = [m for m in marks if m is not None]
    return max(*known, now - MAX_BRIEF) if known else now - FIRST_BRIEF


def _event_since(kind: str, since: datetime):
    """Recorded after ``since``: created_at is when we learned of it, not when it happened."""
    return Cve.cve_id.in_(select(CveEvent.cve_id).where(
        CveEvent.kind == kind, CveEvent.created_at > since, CveEvent.occurred_at >= since - RECENT,
    ))


def _scored_since(since: datetime):
    return and_(
        Cve.cvss >= HIGH_CVSS,
        func.coalesce(Cve.scored_at, Cve.published) > since,
        Cve.published >= since - RECENT,
    )


def _reasons(session, ids: list[str], since: datetime) -> dict[str, list[dict]]:
    out: dict[str, list[dict]] = {i: [] for i in ids}
    if not ids:
        return out
    for e in session.scalars(
        select(CveEvent).where(
            CveEvent.cve_id.in_(ids), CveEvent.kind.in_(("kev_added", "poc_published", "epss_crossed")),
            CveEvent.created_at > since, CveEvent.occurred_at >= since - RECENT,
        ).order_by(CveEvent.occurred_at.desc(), CveEvent.id)
    ):
        out[e.cve_id].append({"kind": e.kind, "source": e.source, "at": e.occurred_at})
    for cve_id, at in session.execute(
        select(Cve.cve_id, func.coalesce(Cve.scored_at, Cve.published)).where(Cve.cve_id.in_(ids), _scored_since(since))
    ):
        out[cve_id].append({"kind": "scored", "source": "NVD", "at": at})
    return out


def _stories(session, since: datetime, exclude: frozenset[str]) -> list[dict]:
    """Newest story per CVE set, most covered first: ten articles on one flaw are one line."""
    # By when we fetched it, as with events; a newly added feed's old articles are still not news.
    rows = session.scalars(
        select(Story).where(
            Story.created_at > since, Story.published > since - FIRST_BRIEF, Story.source.not_in(exclude))
        .order_by(Story.published.desc(), Story.id.desc()).limit(_STORY_SCAN)
    ).all()
    stories = _story_dicts(session, rows)
    cover = Counter(c for s in stories for c in s["cve_ids"])
    ranked = sorted(stories, key=lambda s: -max((cover[c] for c in s["cve_ids"]), default=1))
    out: list[dict] = []
    told: set[str] = set()
    for s in ranked:
        if told.intersection(s["cve_ids"]):
            continue
        told.update(s["cve_ids"])
        out.append({**s, "coverage": max((cover[c] for c in s["cve_ids"]), default=1)})
        if len(out) == STORY_LIMIT:
            break
    return out


def build_brief(
    session, user: User | None, now: datetime, exclude_stories: frozenset[str], *, email: bool = False
) -> dict:
    """Sections of CVE rows; a CVE shown under the user's vendors is not repeated in the general ones."""
    since = brief_since(user, now, email=email)
    items = watch_items(session, user)
    mine = watched(items)
    others = not_(mine) if items else true()
    exploited, exploits = _event_since("kev_added", since), _event_since("poc_published", since)
    changed = or_(exploited, exploits, _event_since("epss_crossed", since), _scored_since(since))

    def section(limit: int, *conds, order=None) -> dict:
        total = session.scalar(select(func.count()).select_from(Cve).where(*conds)) or 0
        rows = session.scalars(select(Cve).where(*conds).order_by(*(order or priority_order(now))).limit(limit)).all()
        return {"total": total, "rows": rows}

    empty = {"total": 0, "rows": []}
    sections = {
        # exploited first, then the usual priority order
        "vendors": section(VENDOR_LIMIT, mine, changed, order=(exploited.desc(), exploits.desc(), *priority_order(now)))
        if items else empty,
        "exploited": section(SECTION_LIMIT, exploited, others),
        "exploits": section(SECTION_LIMIT, exploits, not_(exploited), others),
        "due": section(SECTION_LIMIT, kev_due_within(now), order=(Cve.kev_due, Cve.cve_id)),
    }
    ids = list({c.cve_id for s in sections.values() for c in s["rows"]})
    return {
        "since": since, "items": items, "sections": sections,
        "reasons": _reasons(session, ids, since), "stories": _stories(session, since, exclude_stories),
    }
