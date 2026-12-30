"""Per-user vendor watchlist and the daily brief built on it."""

from __future__ import annotations

from datetime import datetime, timedelta

from sqlalchemy import (
    Text, and_, any_, cast, except_, false, func, literal, not_, or_, select, true, union_all,
)
from sqlalchemy.dialects.postgresql import ARRAY

from cvenom.incidents import Coverage
from cvenom.models import Cve, CveEvent, FollowedCve, Story, User, WatchItem
from cvenom.readmodels import (
    _story_dicts,
    exploited_since,
    kev_due_within,
    poc_since,
    priority_order,
)
from cvenom.schemas import BREACH_SOURCES
from cvenom.software import Match, software_items, software_matches
from cvenom.vendors import vendor_key, vendor_pred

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


def followed_cves(session, user: User | None) -> list[Cve]:
    """Newest follow first."""
    if user is None:
        return []
    return list(session.scalars(
        select(Cve).join(FollowedCve, FollowedCve.cve_id == Cve.cve_id).where(FollowedCve.user_id == user.id)
        .order_by(FollowedCve.created_at.desc(), Cve.cve_id)
    ))


def watched(items: list[WatchItem]):
    """CVEs matching any followed vendor or product; nothing when the list is empty."""
    if not items:
        return false()
    whole = [i.vendor for i in items if not i.product]
    preds = [Cve.vendor_keys.overlap(whole)] if whole else []
    return or_(*preds, *(vendor_pred(i.vendor, i.product) for i in items if i.product))


def concerns(items: list[WatchItem], software: dict[str, list[Match]]):
    """CVEs of a followed vendor, or affecting software the user runs."""
    return or_(watched(items), Cve.cve_id == any_(cast(list(software), ARRAY(Text)))) if software else watched(items)


def user_concerns(session, user: User, ids: list[str] | None = None):
    return concerns(watch_items(session, user), software_matches(session, software_items(session, user), ids))


def watch_counts(session, items: list[WatchItem], now: datetime) -> dict[int, dict]:
    """Counts by item id. Same predicates as the Threats filters each count links to."""
    if not items:
        return {}
    since = now - timedelta(days=WATCH_DAYS)
    conds = {
        "exploited": exploited_since(now, WATCH_DAYS),
        "exploits": poc_since(now, WATCH_DAYS),
        "new": Cve.published >= since,
        "due": kev_due_within(now),
    }
    exploits = select(CveEvent.cve_id).where(CveEvent.kind == "poc_published", CveEvent.occurred_at >= since)
    products = [i for i in items if i.product]
    # Start from the few CVEs any count can include: starting from the vendors, Postgres reads the whole table.
    recent = (
        select(Cve.vendor_keys, *([Cve.summary] if products else []), *(c.label(k) for k, c in conds.items()))
        .where(or_(
            conds["exploited"], conds["new"], conds["due"],
            Cve.cve_id == any_(func.array(exploits.scalar_subquery())),
        ))
        .cte("recent")
    )

    def totals(src):
        return [func.count().filter(src.c[k]).label(k) for k in conds]

    # Whole vendors in one pass, however many there are; a product needs its own text match.
    each = select(func.unnest(recent.c.vendor_keys).label("vendor"), *(recent.c[k] for k in conds)).subquery()
    rows = session.execute(union_all(
        select(each.c.vendor, literal("").label("product"), *totals(each))
        .where(each.c.vendor.in_({i.vendor for i in items if not i.product})).group_by(each.c.vendor),
        *(
            select(literal(i.vendor), literal(i.product), *totals(recent))
            .where(vendor_pred(i.vendor, i.product, recent.c))
            for i in products
        ),
    ))
    counts = {(r.vendor, r.product): {k: getattr(r, k) for k in conds} for r in rows}
    return {i.id: counts.get((i.vendor, i.product), dict.fromkeys(conds, 0)) for i in items}


def brief_since(user: User | None, now: datetime, *, email: bool = False) -> datetime:
    """The email also starts after the previous one, or unread changes would repeat every morning."""
    marks = [user.brief_seen_at, user.brief_emailed_at if email else None] if user is not None else []
    known = [m for m in marks if m is not None]
    return max(*known, now - MAX_BRIEF) if known else now - FIRST_BRIEF


def _event_ids(kind: str, since: datetime):
    """Recorded after ``since``: created_at is when we learned of it, not when it happened."""
    return select(CveEvent.cve_id).where(
        CveEvent.kind == kind, CveEvent.created_at > since, CveEvent.occurred_at >= since - RECENT,
    )


def _event_since(kind: str, since: datetime):
    return Cve.cve_id.in_(_event_ids(kind, since))


def _scored_since(since: datetime):
    return and_(
        Cve.cvss >= HIGH_CVSS,
        func.coalesce(Cve.scored_at, Cve.published) > since,
        Cve.published >= since - RECENT,
    )


def _reasons(session, ids: list[str], since: datetime, followed: list[str]) -> dict[str, list[dict]]:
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
    for cve_id, at in session.execute(
        select(Cve.cve_id, Cve.patched_at).where(Cve.cve_id.in_(set(ids) & set(followed)), Cve.patched_at > since)
    ):
        out[cve_id].append({"kind": "patched", "source": "", "at": at})
    return out


def _run_label(m: Match) -> str:
    name = f"{m.item.label} {m.item.version}".strip()
    return name if m.confirmed or not m.item.version else f"{name} (version not confirmed)"


def _breaches(session, since: datetime, vendors: set[str]) -> list[dict]:
    """New breaches at a followed vendor, by the breached company's name or its domain's."""
    if not vendors:
        return []
    rows = session.scalars(select(Story).where(
        Story.source.in_(BREACH_SOURCES), Story.created_at > since, Story.published > since - FIRST_BRIEF,
    ).order_by(Story.published.desc())).all()

    def keys(s: Story) -> set[str]:
        d = s.details or {}
        return {vendor_key(d.get("name") or ""), vendor_key(".".join((d.get("domain") or "").split(".")[-2:-1]))}

    return _story_dicts(session, [s for s in rows if keys(s) & vendors])


def _stories(session, since: datetime, exclude: frozenset[str]) -> list[dict]:
    """One line per incident, most covered first."""
    # By when we fetched it, as with events; a newly added feed's old articles are still not news.
    rows = session.scalars(
        select(Story).where(
            Story.created_at > since, Story.published > since - FIRST_BRIEF, Story.source.not_in(exclude))
        .order_by(Story.published.desc(), Story.id.desc()).limit(_STORY_SCAN)
    ).all()
    stories = _story_dicts(session, rows)
    return [{**stories[lead], "coverage": 1 + len(rest)} for lead, rest in Coverage(stories).groups()[:STORY_LIMIT]]


def build_brief(
    session, user: User | None, now: datetime, exclude_stories: frozenset[str], *, email: bool = False
) -> dict:
    """Sections of CVE rows; one the user follows, or of their vendors, is not repeated in the general ones."""
    since = brief_since(user, now, email=email)
    items, software = watch_items(session, user), software_items(session, user)
    runs = software_matches(session, software)
    mine = concerns(items, runs)
    followed = [c.cve_id for c in followed_cves(session, user)]
    not_followed = Cve.cve_id.not_in(followed) if followed else true()
    others = and_(not_followed, not_(mine) if items or runs else true())
    exploited, exploits = _event_since("kev_added", since), _event_since("poc_published", since)
    # EXCEPT, not NOT IN: Postgres scans the whole cve table for the latter.
    exploits_only = Cve.cve_id.in_(except_(_event_ids("poc_published", since), _event_ids("kev_added", since)))
    changed = or_(exploited, exploits, _event_since("epss_crossed", since), _scored_since(since))

    def section(limit: int, *conds, order=None) -> dict:
        total = session.scalar(select(func.count()).select_from(Cve).where(*conds)) or 0
        rows = session.scalars(select(Cve).where(*conds).order_by(*(order or priority_order(now))).limit(limit)).all()
        return {"total": total, "rows": rows}

    empty = {"total": 0, "rows": []}
    # exploited first, then the usual priority order
    own_order = (exploited.desc(), exploits.desc(), *priority_order(now))
    sections = {
        "followed": section(
            VENDOR_LIMIT, Cve.cve_id.in_(followed), or_(changed, Cve.patched_at > since), order=own_order)
        if followed else empty,
        "vendors": section(VENDOR_LIMIT, mine, not_followed, changed, order=own_order) if items or runs else empty,
        "exploited": section(SECTION_LIMIT, exploited, others),
        "exploits": section(SECTION_LIMIT, exploits_only, others),
        "due": section(SECTION_LIMIT, kev_due_within(now), order=(Cve.kev_due, Cve.cve_id)),
    }
    ids = list({c.cve_id for s in sections.values() for c in s["rows"]})
    return {
        "since": since, "items": items, "sections": sections, "watching": len(items) + len(software),
        "runs": {i: [_run_label(m) for m in runs[i]] for i in ids if i in runs},
        "breaches": _breaches(session, since, {i.vendor for i in (*items, *software)}),
        "reasons": _reasons(session, ids, since, followed), "stories": _stories(session, since, exclude_stories),
    }
