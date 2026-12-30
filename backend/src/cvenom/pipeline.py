"""Ingestion pipeline and lane views.

``ingest`` does not commit: it flushes and the caller owns the transaction.
"""

import logging
import math
from collections.abc import Callable
from datetime import date, datetime, timedelta, timezone

from sqlalchemy import delete, func, select, union, update
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session, aliased

from cvenom.collectors.base import CollectorResult
from cvenom.config import get_settings
from cvenom.db import upsert_cve
from cvenom.extract import extract_cve_ids, link_story
from cvenom.ingestutil import _DETAILS_MAX_DEPTH, _ID_CHUNK, _in_chunks, _sanitize_details
from cvenom.actors import ActorMatcher, link_actors, load_matcher, relink_recent_stories
from cvenom.models import AlertEvent, Cve, CveEvent, EpssPoint, GeoEvent, Indicator, Story, StoryCveLink, ThreatActor
from cvenom.schemas import (
    CVE_ID_RE,
    MAX_AFFECTED_FIELD_LEN,
    MAX_CVSS_VECTOR_LEN,
    MAX_POC_SOURCE_LEN,
    AffectedVersion,
    CveReference,
    NormalizedActor,
    NormalizedCve,
    NormalizedCveEvent,
    NormalizedGeoEvent,
    NormalizedIndicator,
    NormalizedStory,
    PocLink,
)
from cvenom.ranges import DEFAULT_RANGE, RangeKey, range_start, range_start_date, utc
from cvenom.scoring import CveView, Lane, heat_rank, lanes_for_cve, loud_key, priority_key
from cvenom.textutil import content_hash, find_existing_story, sanitize_text
from cvenom.timeline import derived_events, insert_cve_events

log = logging.getLogger(__name__)

_UNIQUE_VIOLATION = "23505"


def _is_unique_violation(exc: IntegrityError) -> bool:
    return getattr(exc.orig, "sqlstate", None) == _UNIQUE_VIOLATION


def _retry_unique(session: Session, work: Callable[[], None]) -> None:
    """Run ``work`` in a SAVEPOINT; retry once on a unique violation (concurrent insert).

    Any other IntegrityError (FK, NOT NULL) re-raises immediately.
    """
    for attempt in (1, 2):
        try:
            with session.begin_nested():
                work()
            return
        except IntegrityError as exc:
            if attempt == 2 or not _is_unique_violation(exc):
                raise


def _ingest_story(session: Session, story: NormalizedStory, matcher: ActorMatcher) -> None:
    cve_ids = extract_cve_ids(f"{story.title} {story.summary}") | set(story.cve_ids)  # raw text
    title = sanitize_text(story.title)
    summary = sanitize_text(story.summary)
    digest = content_hash(title, summary)
    if find_existing_story(session, story.url, digest) is not None:
        return
    row = Story(
        url=story.url,
        content_hash=digest,
        source=story.source,
        title=title,
        summary=summary,
        published=story.published,
        details=_sanitize_details(story.details),
    )
    session.add(row)
    session.flush()
    link_story(session, row, cve_ids)
    link_actors(session, row.id, matcher.find(f"{title} {summary}"))
    if cve_ids:
        # NormalizedCveEvent.source is capped at 64 chars and rejects control characters;
        # same prefix as the migration backfill (left(source, 64)).
        event_source = sanitize_text(story.source)[:64] or "unknown"
        insert_cve_events(session, [
            NormalizedCveEvent(
                cve_id=cve_id, kind="first_news", occurred_at=story.published,
                source=event_source, detail={"title": title, "url": story.url},
            )
            for cve_id in sorted(cve_ids)
        ])


def _drop_known_kev_events(session: Session, events: list[dict]) -> list[dict]:
    """Drop ``kev_added`` events for CVEs that are ALREADY kev=True in the DB.

    The sticky DB kev flag acts as a second seen-set: a CVE listed by both CISA
    and VulnCheck (or re-emitted after lost/corrupt collector state) alerts once.
    Must run before the result's CVEs are upserted.

    Final rule for a ``kev_added`` event on an already-KEV CVE:
      * VulnCheck (or any non-CISA source): always dropped.
      * CISA: passes if and only if ``cve.kev_alerted_at IS NULL``, i.e. no
        ``kev_added`` alert event was ever persisted for the CVE (VulnCheck may
        have flagged it silently via its first-run baseline or the recency gate
        in ``collectors/seenstate.py``). ``persist_events`` stamps
        ``kev_alerted_at``, so a CVE alerts once, from whichever source is first.
    The CISA collector's own seen-set and 14-day recency gate still apply
    upstream: only a listing new to CISA's seen-set and added within
    ``kev_alert_max_age_days`` (or with an unknown date) emits at all, so very
    old CISA additions never alert.
    """
    kev_ids = [e.get("cve_id") for e in events if e.get("type") == "kev_added"]
    if not kev_ids:
        return events
    already = set(_in_chunks(session, Cve.cve_id, kev_ids, Cve.kev.is_(True)))
    never_alerted = set(
        _in_chunks(session, Cve.cve_id, kev_ids, Cve.kev.is_(True), Cve.kev_alerted_at.is_(None))
    )

    def dropped(e: dict) -> bool:
        if e.get("type") != "kev_added" or e.get("cve_id") not in already:
            return False
        return not (e.get("source") == "cisa" and e.get("cve_id") in never_alerted)

    return [e for e in events if not dropped(e)]


def _sanitize_opt(value: str | None) -> str | None:
    return None if value is None else sanitize_text(value)


def _sanitized_references(refs: list[CveReference] | None) -> list[CveReference] | None:
    if refs is None:
        return None
    out = []
    for ref in refs:
        url = sanitize_text(ref.url)
        if url:
            tags = [clean for t in ref.tags if (clean := sanitize_text(t))]
            # model_construct: the url was validated at the boundary; it is now entity-escaped
            # text for a JSON column (links decode it once on render).
            out.append(CveReference.model_construct(url=url, tags=tags))
    return out


def _sanitized_pocs(pocs: list[PocLink] | None) -> list[PocLink] | None:
    if pocs is None:
        return None
    out = []
    for poc in pocs:
        url, source = sanitize_text(poc.url), sanitize_text(poc.source)
        # Entity-escaping can grow the source past its bound: drop the link rather than truncate it.
        if url and source and len(source) <= MAX_POC_SOURCE_LEN:
            # model_construct: validated at the boundary; now entity-escaped text (see references).
            out.append(PocLink.model_construct(url=url, source=source))
    return out


def _withdraw_pocs(session: Session, source: str, ids: list[str]) -> None:
    """Drop ``source``'s PoC links from these CVEs; clear the badge where no PoC evidence is left.

    Evidence is a stored link from another source or any poc_published event (Metasploit,
    Exploit-DB, ... record theirs as events). This is the only path that turns poc_badge off.
    """
    rows = _in_chunks(session, Cve, ids)
    with_events: set[str] = set()
    for i in range(0, len(ids), _ID_CHUNK):
        with_events.update(session.scalars(select(CveEvent.cve_id).where(
            CveEvent.cve_id.in_(ids[i : i + _ID_CHUNK]), CveEvent.kind == "poc_published")))
    for row in rows:
        kept = [p for p in row.pocs or [] if not (isinstance(p, dict) and p.get("source") == source)]
        if kept != (row.pocs or []):
            row.pocs = kept
        if row.poc_badge and not kept and row.cve_id not in with_events:
            row.poc_badge = False


def _sanitized_vector(value: str | None) -> str | None:
    # Entity-escaping can grow the text past the String(255) column: drop it instead.
    clean = _sanitize_opt(value)
    return None if clean is None or len(clean) > MAX_CVSS_VECTOR_LEN else clean


def _sanitized_versions(entries: list[AffectedVersion] | None) -> list[AffectedVersion] | None:
    if entries is None:
        return None
    out = []
    for entry in entries:
        clean = {k: (None if v is None else sanitize_text(v)) for k, v in entry.model_dump().items()}
        # Entity-escaping can grow a string past 128: drop the entry rather than truncate it.
        if not clean["product"] or any(len(v) > MAX_AFFECTED_FIELD_LEN for v in clean.values() if v):
            continue
        out.append(AffectedVersion.model_construct(**{k: (v or None) for k, v in clean.items()}))
    return out


def _sanitized(cve: NormalizedCve) -> NormalizedCve:
    return cve.model_copy(update={
        "summary": sanitize_text(cve.summary),
        "affected": [clean for a in cve.affected if (clean := sanitize_text(a))],
        "kev_name": _sanitize_opt(cve.kev_name),
        "kev_action": _sanitize_opt(cve.kev_action),
        "kev_notes": _sanitize_opt(cve.kev_notes),
        "cvss_vector": _sanitized_vector(cve.cvss_vector),
        "cwes": None if cve.cwes is None else [clean for c in cve.cwes if (clean := sanitize_text(c))],
        "references": _sanitized_references(cve.references),
        "affected_versions": _sanitized_versions(cve.affected_versions),
        "pocs": _sanitized_pocs(cve.pocs),
    })


_GEO_CHUNK = 500
_GEO_UPDATE_COLS = (
    "observed_at", "magnitude", "label", "details", "kind",
    "country_code", "asn", "cve_id", "story_url",
)


def _upsert_geo_events(session: Session, events: list[NormalizedGeoEvent]) -> None:
    """Chunked ON CONFLICT upsert keyed on (source, external_id); first_seen is kept.

    A chunk may not repeat a key (Postgres would reject the second touch), so
    duplicates collapse to the last occurrence first.
    """
    by_key = {}
    for e in events:
        by_key[(e.source, e.external_id)] = {
            "source": e.source,
            "external_id": e.external_id,
            "kind": e.kind,
            "country_code": e.country_code,
            "asn": e.asn,
            "observed_at": e.observed_at,
            "magnitude": e.magnitude,
            "label": sanitize_text(e.label) if e.label is not None else None,
            "cve_id": e.cve_id,
            "story_url": e.story_url,
            "details": _sanitize_details(e.details),
        }
    values = list(by_key.values())
    for i in range(0, len(values), _GEO_CHUNK):
        stmt = pg_insert(GeoEvent).values(values[i : i + _GEO_CHUNK])
        stmt = stmt.on_conflict_do_update(
            index_elements=["source", "external_id"],
            set_={c: getattr(stmt.excluded, c) for c in _GEO_UPDATE_COLS},
        )
        session.execute(stmt)


_EPSS_CHUNK = 10_000
_INDICATOR_CHUNK = 500


def _upsert_indicators(session: Session, indicators: list[NormalizedIndicator]) -> None:
    """Chunked upsert keyed on (source, type, value): first_seen keeps the earliest, last_seen
    the latest; descriptive fields take the incoming value when it is set."""
    by_key: dict[tuple[str, str, str], dict] = {}
    for i in indicators:
        key = (i.source, i.type, i.value)
        prev = by_key.get(key)
        by_key[key] = {
            "source": i.source,
            "type": i.type,
            "value": i.value,
            "host": i.host,
            "network": i.value if i.type == "cidr" else None,
            "malware": sanitize_text(i.malware) if i.malware else None,
            "threat": sanitize_text(i.threat) if i.threat else None,
            "tags": [sanitize_text(t) for t in i.tags],
            "confidence": i.confidence,
            "reference": i.reference,
            "first_seen": min(i.first_seen, prev["first_seen"]) if prev else i.first_seen,
            "last_seen": max(i.last_seen, prev["last_seen"]) if prev else i.last_seen,
        }
    values = list(by_key.values())
    table = Indicator.__table__
    for n in range(0, len(values), _INDICATOR_CHUNK):
        stmt = pg_insert(Indicator).values(values[n : n + _INDICATOR_CHUNK])
        ex = stmt.excluded
        stmt = stmt.on_conflict_do_update(
            constraint="uq_indicator_source_type_value",
            set_={
                "first_seen": func.least(table.c.first_seen, ex.first_seen),
                "last_seen": func.greatest(table.c.last_seen, ex.last_seen),
                "malware": func.coalesce(ex.malware, table.c.malware),
                "threat": func.coalesce(ex.threat, table.c.threat),
                "tags": ex.tags,
                "confidence": func.coalesce(ex.confidence, table.c.confidence),
                "reference": func.coalesce(ex.reference, table.c.reference),
            },
        )
        session.execute(stmt)


def purge_old_indicators(session: Session, now: datetime, *, days: int) -> int:
    """Delete indicators not seen for ``days``; returns the row count. No commit."""
    cutoff = now - timedelta(days=days)
    return session.execute(delete(Indicator).where(Indicator.last_seen < cutoff)).rowcount


def _sync_actors(session: Session, actors: list[NormalizedActor]) -> None:
    """Upsert the actor catalog, then re-link recent stories (names or aliases may have changed).

    Actors missing from the catalog are kept: an upstream removal is rare and the links stay
    useful history.
    """
    if not actors:
        return
    by_id = {a.id: a for a in actors}
    rows = [
        {
            "id": a.id,
            "name": sanitize_text(a.name),
            "aliases": [sanitize_text(x) for x in a.aliases],
            "country": a.country,
            "description": sanitize_text(a.description),
            "mitre_id": a.mitre_id,
            "refs": a.refs,
        }
        for a in by_id.values()
    ]
    for n in range(0, len(rows), _INDICATOR_CHUNK):
        stmt = pg_insert(ThreatActor).values(rows[n : n + _INDICATOR_CHUNK])
        ex = stmt.excluded
        stmt = stmt.on_conflict_do_update(
            index_elements=["id"],
            set_={c: getattr(ex, c) for c in ("name", "aliases", "country", "description", "mitre_id", "refs")}
            | {"updated_at": func.now()},
        )
        session.execute(stmt)
    since = datetime.now(timezone.utc) - timedelta(days=get_settings().actor_relink_days)
    relink_recent_stories(session, load_matcher(session), since)


def purge_old_geo_events(session: Session, now: datetime, *, days: int) -> int:
    """Delete geo events observed before ``now - days``; returns the row count. No commit."""
    now = utc(now)
    cutoff = now - timedelta(days=days)
    return session.execute(delete(GeoEvent).where(GeoEvent.observed_at < cutoff)).rowcount


def ingest(session: Session, result: CollectorResult, *, enrich_only: bool = False,
           collector: str | None = None) -> list[dict]:
    """Persist a collector result and return its events.

    ``kev_added`` events for CVEs already KEV in the DB are dropped; all other
    events pass through unchanged. enrich_only skips unknown CVEs and all
    stories (so nothing can stub-create CVEs).
    """
    events = _drop_known_kev_events(session, result.events)
    epss_before: dict[str, float | None] = {}  # only the enrich path (EPSS) carries percentiles

    if enrich_only:
        # Prefetch the existing rows in chunks: unknown ids are skipped without a
        # query, and upsert_cve's session.get hits the identity map (the dict keeps
        # the rows strongly referenced). No insert can happen on this path, so no
        # SAVEPOINT/retry is needed.
        existing = {r.cve_id: r for r in _in_chunks(session, Cve, (c.cve_id for c in result.cves))}
        # Read before the upsert overwrites it: "EPSS crossed" needs the previous percentile.
        epss_before = {cve_id: r.epss_percentile for cve_id, r in existing.items()}
        upserted = [c for c in result.cves if c.cve_id in existing]
        for cve in upserted:
            upsert_cve(session, _sanitized(cve))
    else:
        upserted = list(result.cves)
        for cve in upserted:
            data = _sanitized(cve)
            _retry_unique(session, lambda data=data: upsert_cve(session, data))
        if result.actors is not None:
            _sync_actors(session, result.actors)
        if result.stories:
            matcher = load_matcher(session)
            for story in result.stories:
                _retry_unique(session, lambda story=story: _ingest_story(session, story, matcher))
    for source, gone in result.pocs_gone.items():
        _withdraw_pocs(session, source, gone)

    cve_events = derived_events(
        upserted, collector=collector, now=datetime.now(timezone.utc), cfg=get_settings(),
        epss_before=epss_before,
    ) + list(result.cve_events)
    if cve_events:
        insert_cve_events(session, cve_events)

    # Geo events never create CVE rows (cve_id is a plain reference), so they are
    # processed regardless of enrich_only.
    if result.geo_events:
        _upsert_geo_events(session, result.geo_events)
    if result.indicators:
        _upsert_indicators(session, result.indicators)
    for n in range(0, len(result.epss_points), _EPSS_CHUNK):
        session.execute(pg_insert(EpssPoint).on_conflict_do_nothing(), [
            {"cve_id": c, "day": d, "score": s} for c, d, s in result.epss_points[n : n + _EPSS_CHUNK]
        ])

    session.flush()
    return events


def _json_safe(value, depth: int = 0):
    """JSON/JSONB-safe copy: dates -> ISO strings, NUL stripped, NaN/Inf -> None."""
    if isinstance(value, str):
        return value.replace("\x00", "")
    if value is None or isinstance(value, (bool, int)):
        return value
    if isinstance(value, float):
        return value if math.isfinite(value) else None
    if isinstance(value, (datetime, date)):
        return value.isoformat()
    if depth >= _DETAILS_MAX_DEPTH + 4:
        return None
    if isinstance(value, dict):
        return {str(k).replace("\x00", ""): _json_safe(v, depth + 1) for k, v in value.items()}
    if isinstance(value, (list, tuple, set, frozenset)):
        return [_json_safe(v, depth + 1) for v in value]
    return str(value).replace("\x00", "")


def persist_events(session: Session, events: list[dict], *, source_default: str) -> int:
    """Write events as AlertEvent outbox rows in the caller's transaction (no commit).

    Malformed events are skipped with a WARNING, never raised. Events repeating a
    (type, cve_id) pair within one call are written once (events without a cve_id are never deduped). Returns the count added.
    """
    seen: set[tuple[str, str | None]] = set()
    added = 0
    kev_alerted: set[str] = set()
    for e in events:
        etype = e.get("type") if isinstance(e, dict) else None
        cve_id = e.get("cve_id") if isinstance(e, dict) else None
        source = (e.get("source") or source_default) if isinstance(e, dict) else None
        if not (
            isinstance(etype, str) and 0 < len(etype) <= 64
            and (cve_id is None or (isinstance(cve_id, str) and CVE_ID_RE.fullmatch(cve_id)))
            and isinstance(source, str) and 0 < len(source) <= 64
        ):
            log.warning("skipping invalid alert event (type=%r)", etype if isinstance(etype, str) else None)
            continue
        if "\x00" in etype or "\x00" in source:
            log.warning("skipping alert event with NUL in type/source")
            continue
        if cve_id is not None:
            key = (etype, cve_id)
            if key in seen:
                continue
            seen.add(key)
        payload = {k: v for k, v in e.items() if k not in ("type", "cve_id", "source")}
        session.add(AlertEvent(type=etype, cve_id=cve_id, source=source, payload=_json_safe(payload)))
        added += 1
        if etype == "kev_added" and cve_id is not None:
            kev_alerted.add(cve_id)
    if added:
        session.flush()
    if kev_alerted:
        # Same transaction as the events: stamp the first kev_added alert per CVE.
        for i in range(0, len(kev_alerted), _ID_CHUNK):
            session.execute(
                update(Cve)
                .where(
                    Cve.cve_id.in_(list(kev_alerted)[i : i + _ID_CHUNK]),
                    Cve.kev_alerted_at.is_(None),
                )
                .values(kev_alerted_at=func.now())
                .execution_options(synchronize_session=False)
            )
    return added


def lane_views(
    session: Session,
    now: datetime,
    rng: RangeKey = DEFAULT_RANGE,
    exclude_sources: frozenset[str] = frozenset(),
) -> dict[Lane, list[CveView]]:
    cfg = get_settings()
    now = utc(now)
    loud_cutoff = fresh_cutoff = range_start(now, rng)
    kev_cutoff_date = range_start_date(now, rng)
    likely_cutoff = now - timedelta(days=cfg.likely_window_days)

    recent_link = (
        select(StoryCveLink.cve_id)
        .join(Story, Story.id == StoryCveLink.story_id)
        .where(
            Story.published >= loud_cutoff,
            Story.source.not_in(exclude_sources),
        )
    )
    # IN over a UNION, not one OR: each branch uses its own index, an OR scans the whole table.
    c = aliased(Cve)
    ids = union(
        select(c.cve_id).where(c.kev.is_(True), c.kev_added >= kev_cutoff_date),
        select(c.cve_id).where(
            c.kev.is_not(True),
            c.epss_percentile >= cfg.epss_percentile_threshold,
            c.published >= likely_cutoff,
        ),
        select(c.cve_id).where(
            c.kev.is_not(True),
            c.cvss >= cfg.fresh_cvss_floor,
            c.published >= fresh_cutoff,
        ),
        recent_link,
    )
    # Only the CveView fields: whole rows dragged every candidate's large JSONB columns along.
    candidates = select(
        Cve.cve_id, Cve.published, Cve.cvss, Cve.epss_percentile, Cve.kev, Cve.patch_available,
        Cve.poc_badge, Cve.kev_added, Cve.kev_ransomware,
    ).where(Cve.cve_id.in_(ids))
    rows = session.execute(candidates).all()

    counts: dict[str, tuple[int, datetime | None]] = {}
    if rows:
        counts = {
            cid: (int(n), last)
            for cid, n, last in session.execute(
                select(StoryCveLink.cve_id, func.count(), func.max(Story.published))
                .join(Story, Story.id == StoryCveLink.story_id)
                .where(  # no id filter: every CVE linked in this window is a candidate above
                    Story.published >= loud_cutoff,
                    Story.source.not_in(exclude_sources),
                )
                .group_by(StoryCveLink.cve_id)
            ).all()
        }

    lanes: dict[Lane, list[CveView]] = {lane: [] for lane in Lane}
    for r in rows:
        view = CveView(
            cve_id=r.cve_id,
            published=r.published,
            cvss=r.cvss,
            epss_percentile=r.epss_percentile,
            kev=r.kev,
            recent_story_count=counts.get(r.cve_id, (0, None))[0],
            last_story_at=counts.get(r.cve_id, (0, None))[1],
            patch_available=r.patch_available,
            poc_badge=r.poc_badge,
            kev_added=r.kev_added,
            kev_ransomware=r.kev_ransomware,
        )
        for lane in lanes_for_cve(view, now, cfg, rng):
            lanes[lane].append(view)
    for lane, views in lanes.items():
        if lane is Lane.EXPLOITED:
            views.sort(key=lambda v: priority_key(v, now))
        elif lane is Lane.LOUD:
            views.sort(key=lambda v: loud_key(v, now, cfg))
        else:
            views.sort(key=lambda v: (-heat_rank(v, now, cfg), v.cve_id))
    return lanes
