"""Read models for indicators (IOC lookup) and threat actors."""

from __future__ import annotations

import ipaddress
import re
import uuid
from datetime import datetime, timedelta

from sqlalchemy import Text, and_, case, cast, func, or_, select
from sqlalchemy.dialects.postgresql import INET
from sqlalchemy.orm import Session

from cvenom.models import Cve, Indicator, Story, StoryActorLink, StoryCveLink, ThreatActor
from cvenom.schemas import DOMAIN_RE, normalize_indicator_value

_HEX = re.compile(r"[0-9a-fA-F]+", re.ASCII)
_HASH_KIND = {32: "md5", 40: "sha1", 64: "sha256"}
ACTOR_ACTIVITY_DAYS = 90


def _escape_like(q: str) -> str:
    return q.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")


def classify_query(q: str) -> tuple[str, list]:
    """(query kind, SQL conditions OR-ed together) for an indicator search string.

    shortcut: IP and CIDR lookups OR a range test into the query, so Postgres scans the table
    (under 1 ms at ~10k rows); add a GiST inet_ops index on network if the store grows past ~1M.
    """
    text = q.strip()
    try:
        ip = ipaddress.ip_address(text.strip("[]"))
    except ValueError:
        ip = None
    if ip is not None:
        addr = str(ip)
        return "ip", [
            and_(Indicator.type == "ip", Indicator.value == addr),
            Indicator.host == addr,
            and_(Indicator.type == "cidr", Indicator.network.op(">>=")(cast(addr, INET))),
        ]
    if "/" in text and not text.lower().startswith(("http://", "https://")):
        try:
            net = str(ipaddress.ip_network(text, strict=False))
        except ValueError:
            net = None
        if net is not None:  # ranges overlapping the query, plus IPs inside it
            return "cidr", [
                and_(Indicator.type == "cidr", Indicator.network.op("&&")(cast(net, INET))),
                # CASE, not AND: SQL does not promise to test the type before casting a domain.
                case((Indicator.type == "ip", cast(Indicator.value, INET)), else_=None)
                .op("<<=")(cast(net, INET)),
            ]
    if len(text) in _HASH_KIND and _HEX.fullmatch(text):
        return "hash", [Indicator.value == text.lower()]
    if text.lower().startswith(("http://", "https://")):
        try:
            url, host = normalize_indicator_value("url", text)
        except ValueError:
            url, host = text, None
        conds = [and_(Indicator.type == "url", Indicator.value == url)]
        return "url", conds + ([Indicator.host == host] if host else [])
    domain = text.lower().rstrip(".")
    if DOMAIN_RE.fullmatch(domain):
        # The domain itself, URLs on it, and its subdomains.
        sub = f"%.{_escape_like(domain)}"
        return "domain", [Indicator.host == domain, Indicator.host.like(sub, escape="\\")]
    pat = f"%{_escape_like(text)}%"
    return "text", [Indicator.malware.ilike(pat, escape="\\"), Indicator.threat.ilike(pat, escape="\\")]


def search_indicators(
    session: Session,
    *,
    q: str | None,
    type_: str | None,
    source: str | None,
    page: int,
    page_size: int,
) -> dict:
    conds = []
    kind = "none"
    if q and q.strip():
        kind, any_of = classify_query(q)
        conds.append(or_(*any_of))
    if type_ is not None:
        conds.append(Indicator.type == type_)
    if source is not None:
        conds.append(Indicator.source == source)
    total = session.scalar(select(func.count()).select_from(Indicator).where(*conds)) or 0
    rows = session.scalars(
        select(Indicator)
        .where(*conds)
        .order_by(Indicator.last_seen.desc(), Indicator.id.desc())
        .limit(page_size)
        .offset((page - 1) * page_size)
    ).all()
    sources = dict(
        session.execute(select(Indicator.source, func.count()).group_by(Indicator.source)).all()
    )
    return {
        "items": [
            {
                "type": r.type, "value": r.value, "source": r.source, "malware": r.malware,
                "threat": r.threat, "tags": [t for t in r.tags or [] if isinstance(t, str)],
                "confidence": r.confidence, "reference": r.reference,
                "first_seen": r.first_seen, "last_seen": r.last_seen,
            }
            for r in rows
        ],
        "page": page,
        "page_size": page_size,
        "total": int(total),
        "query_kind": kind,
        "sources": {k: int(v) for k, v in sources.items()},
    }


# --- Threat actors ---------------------------------------------------------


def _activity(now: datetime, hidden: frozenset[str]):
    """Subquery: per actor, stories naming it in the activity window and the latest one."""
    conds = [Story.published >= now - timedelta(days=ACTOR_ACTIVITY_DAYS)]
    if hidden:
        conds.append(Story.source.not_in(hidden))
    return (
        select(
            StoryActorLink.actor_id.label("actor_id"),
            func.count().label("n"),
            func.max(Story.published).label("last"),
        )
        .join(Story, Story.id == StoryActorLink.story_id)
        .where(*conds)
        .group_by(StoryActorLink.actor_id)
        .subquery()
    )


def _actor_item(a: ThreatActor, n: int | None, last: datetime | None) -> dict:
    return {
        "id": str(a.id), "name": a.name, "country": a.country,
        "aliases": [x for x in a.aliases or [] if isinstance(x, str)],
        "mitre_id": a.mitre_id, "story_count": int(n or 0), "last_seen": last,
    }


def search_actors(
    session: Session, now: datetime, *, q: str | None, active: bool, page: int, page_size: int,
    hidden: frozenset[str] = frozenset(),
) -> dict:
    act = _activity(now, hidden)
    conds = []
    if q and q.strip():
        pat = f"%{_escape_like(q.strip())}%"
        # shortcut: aliases (a JSONB array) are matched as their JSON text, so a query holding
        # JSON punctuation can match across elements; fine for ~1k actors, revisit if it misleads.
        conds.append(or_(
            ThreatActor.name.ilike(pat, escape="\\"),
            cast(ThreatActor.aliases, Text).ilike(pat, escape="\\"),
        ))
    if active:
        conds.append(act.c.n.is_not(None))
    base = select(ThreatActor, act.c.n, act.c.last).outerjoin(act, act.c.actor_id == ThreatActor.id)
    total = session.scalar(select(func.count()).select_from(base.where(*conds).subquery())) or 0
    rows = session.execute(
        base.where(*conds)
        .order_by(act.c.last.desc().nulls_last(), ThreatActor.name)
        .limit(page_size)
        .offset((page - 1) * page_size)
    ).all()
    return {
        "items": [_actor_item(a, n, last) for a, n, last in rows],
        "page": page,
        "page_size": page_size,
        "total": int(total),
    }


def actor_detail(
    session: Session, now: datetime, actor_id: str, hidden: frozenset[str] = frozenset()
) -> dict | None:
    try:
        key = uuid.UUID(actor_id)
    except ValueError:
        return None
    act = _activity(now, hidden)
    row = session.execute(
        select(ThreatActor, act.c.n, act.c.last)
        .outerjoin(act, act.c.actor_id == ThreatActor.id)
        .where(ThreatActor.id == key)
    ).first()
    if row is None:
        return None
    a, n, last = row
    visible = [Story.source.not_in(hidden)] if hidden else []
    stories = session.execute(
        select(Story.title, Story.url, Story.source, Story.published)
        .join(StoryActorLink, StoryActorLink.story_id == Story.id)
        .where(StoryActorLink.actor_id == key, *visible)
        .order_by(Story.published.desc(), Story.id.desc())
        .limit(50)
    ).all()
    cves = session.execute(
        select(Cve.cve_id, Cve.cvss, Cve.kev, Cve.epss_percentile, func.count().label("stories"))
        .join(StoryCveLink, StoryCveLink.cve_id == Cve.cve_id)
        .join(StoryActorLink, StoryActorLink.story_id == StoryCveLink.story_id)
        .join(Story, Story.id == StoryCveLink.story_id)
        .where(StoryActorLink.actor_id == key, *visible)
        .group_by(Cve.cve_id)
        .order_by(Cve.kev.desc(), func.count().desc(), Cve.cvss.desc().nulls_last(), Cve.cve_id)
        .limit(50)
    ).all()
    return {
        **_actor_item(a, n, last),
        "description": a.description or "",
        "refs": [r for r in a.refs or [] if isinstance(r, str)],
        "stories": [r._asdict() for r in stories],
        "cves": [r._asdict() for r in cves],
    }


def actors_for_cve(session: Session, cve_id: str, hidden: frozenset[str] = frozenset()) -> list[dict]:
    """Actors named in stories that also name this CVE, most-mentioned first (max 10)."""
    visible = [Story.source.not_in(hidden)] if hidden else []
    rows = session.execute(
        select(ThreatActor.id, ThreatActor.name, ThreatActor.country)
        .join(StoryActorLink, StoryActorLink.actor_id == ThreatActor.id)
        .join(StoryCveLink, StoryCveLink.story_id == StoryActorLink.story_id)
        .join(Story, Story.id == StoryActorLink.story_id)
        .where(StoryCveLink.cve_id == cve_id, *visible)
        .group_by(ThreatActor.id)
        .order_by(func.count().desc(), ThreatActor.name)
        .limit(10)
    ).all()
    return [{"id": str(i), "name": n, "country": c} for i, n, c in rows]
