"""The dashboard's shared reads: rendered once, cached in Redis, pushed to open tabs.

Everyone at the same range sees the same data, except that signed-in callers also see the
restricted sources (see deps.RESTRICTED_SOURCES), so the parts those reach are kept per audience.
Never put anything personal (watchlist, brief) here.

The API fills a missing entry; after each ingest the worker replaces them all and publishes what
changed. Lanes are pushed as a patch against the version published before (see lanes_patch).
"""

from __future__ import annotations

import gzip
import json
import threading
from collections import defaultdict
from datetime import datetime
from functools import partial
from typing import Literal

import anyio.from_thread
from fastapi import Request, Response
from pydantic import TypeAdapter
from redis.exceptions import RedisError
from sqlalchemy import select
from sqlalchemy.orm import Session

from cvenom import live
from cvenom.models import Cve, User
from cvenom.pipeline import lane_views
from cvenom.ranges import RANGE_DAYS, RangeKey
from cvenom.readmodels import (
    cve_item, cve_volume, geo_summary, last_seen_map, loud_stories, summary_counts,
)
from cvenom.schemas import NOT_NEWS
from cvenom.scoring import Lane

from .deps import RESTRICTED_SOURCES
from .ratelimit import get_redis, warn_rate_limited
from .schemas_api import GeoSummaryItem, LanesOut, LoudStory, SummaryOut, VolumeOut

Part = Literal["summary", "volume", "geo", "lanes", "loud"]
Audience = Literal["user", "anon"]
AUDIENCES: tuple[Audience, ...] = ("user", "anon")

# Rows per list on the dashboard (frontend LANE_CAP); other limits are computed per request.
LIST_ROWS = 100
# The windows slide, so an entry also ages out without any new data.
CACHE_TTL_S = 60
MAX_PATCH_BYTES = 32_768  # above this a tab fetches the (compressed) lanes instead

_PREFIX = "cvenom:dash:"
_LAST = _PREFIX + "last"  # hash: the last published version of every entry
_LOCK = _PREFIX + "lock"
_BY_AUDIENCE = frozenset({"lanes", "loud"})
_PARTS_FOR: dict[str, tuple[Part, ...]] = {
    "lanes": ("summary", "volume", "lanes"),
    "stories": ("lanes", "loud"),
    "geo": ("geo",),
}
_ADAPTERS: dict[str, TypeAdapter] = {
    "summary": TypeAdapter(SummaryOut), "volume": TypeAdapter(VolumeOut), "lanes": TypeAdapter(LanesOut),
    "geo": TypeAdapter(list[GeoSummaryItem]), "loud": TypeAdapter(list[LoudStory]),
}
# One computation per entry at a time in this process; the key set is small and fixed.
_filling: dict[str, threading.Lock] = defaultdict(threading.Lock)


def lanes_data(session: Session, now: datetime, rng: RangeKey, hidden: frozenset[str], limit: int) -> dict:
    # Advisories link CVEs but are not news: they never make a CVE Loud.
    views = lane_views(session, now, rng, hidden | NOT_NEWS)
    capped = {lane: v[:limit] for lane, v in views.items()}
    ids = list({v.cve_id for vs in capped.values() for v in vs})
    rows: dict[str, Cve] = {}
    if ids:  # ONE query for the fields CveView lacks
        rows = {c.cve_id: c for c in session.scalars(select(Cve).where(Cve.cve_id.in_(ids)))}
    seen = last_seen_map(session, ids, hidden)
    return {
        lane.value: {
            "total": len(views.get(lane, [])),
            "items": [
                cve_item(rows[v.cve_id], v.recent_story_count, seen.get(v.cve_id))
                for v in capped.get(lane, []) if v.cve_id in rows
            ],
        }
        for lane in Lane
    }


def _render(session: Session, part: Part, rng: RangeKey, audience: Audience, now: datetime) -> bytes:
    hidden = RESTRICTED_SOURCES if audience == "anon" else frozenset()
    if part == "summary":
        data = summary_counts(session, now, rng)
    elif part == "volume":
        data = cve_volume(session, now, rng)
    elif part == "geo":
        data = geo_summary(session, now, window_hours=RANGE_DAYS[rng] * 24)
    elif part == "lanes":
        data = lanes_data(session, now, rng, hidden, LIST_ROWS)
    else:
        data = loud_stories(session, now, limit=LIST_ROWS, rng=rng, exclude_sources=hidden | NOT_NEWS)
    adapter = _ADAPTERS[part]
    return adapter.dump_json(adapter.validate_python(data))


def _entry(part: Part, rng: RangeKey, audience: Audience) -> str:
    return f"{part}:{rng}:{audience if part in _BY_AUDIENCE else 'all'}"


def _redis_call(fn, *args, **kwargs):
    """The app's async client, from a sync route's worker thread. None when Redis is down."""
    try:
        return anyio.from_thread.run(partial(fn, *args, **kwargs))
    except (RedisError, OSError):
        warn_rate_limited("dashboard", "dashboard cache unavailable; computing")
        return None


def cached_response(
    request: Request, session: Session, part: Part, rng: RangeKey, user: User | None, now: datetime
) -> Response:
    """For routes behind the auth dependencies only: the caller has been checked by now."""
    audience: Audience = "anon" if user is None else "user"
    redis = get_redis(request.app)
    entry = _entry(part, rng, audience)
    packed = _redis_call(redis.get, _PREFIX + entry)
    if packed is None:
        with _filling[entry]:
            packed = _redis_call(redis.get, _PREFIX + entry)
            if packed is None:
                packed = gzip.compress(_render(session, part, rng, audience, now), 6, mtime=0)
                # NX: never replace a newer entry the worker wrote while this one was computed.
                _redis_call(redis.set, _PREFIX + entry, packed, ex=CACHE_TTL_S, nx=True)
    # Guests get plain JSON: ResponseCacheMiddleware stores their body as text.
    if user is not None and "gzip" in request.headers.get("accept-encoding", ""):
        return Response(packed, media_type="application/json",
                        headers={"Content-Encoding": "gzip", "Vary": "Accept-Encoding"})
    return Response(gzip.decompress(packed), media_type="application/json")


def lanes_patch(old: dict, new: dict) -> dict:
    """What turns lanes ``old`` into ``new``: every row's id and story count in order, plus the
    items that are new or changed. The count is always sent because it also moves with the clock;
    every other field changes only by an ingest."""
    def items(lanes: dict) -> dict[str, dict]:
        return {i["cve_id"]: i for lane in lanes.values() for i in lane["items"]}

    before = items(old)
    return {
        "lanes": {
            name: {"total": lane["total"], "rows": [[i["cve_id"], i["recent_story_count"]] for i in lane["items"]]}
            for name, lane in new.items()
        },
        "items": {k: i for k, i in items(new).items() if before.get(k) != i},
    }


def _pushed(part: Part, audience: Audience, old: bytes | None, new: bytes) -> dict | None:
    """The data to send with the notification, or None when tabs should fetch it."""
    if part in ("summary", "volume"):
        return json.loads(new)
    # A guest's lanes may come from ResponseCacheMiddleware, up to 30 s old: no base to patch.
    if part != "lanes" or audience == "anon" or old is None:
        return None
    patch = lanes_patch(json.loads(old), json.loads(new))
    return patch if len(json.dumps(patch)) <= MAX_PATCH_BYTES else None


def refresh(session_factory, redis, what: list[str], now: datetime) -> bool:
    """Worker, after an ingest commits: re-render the entries ``what`` can affect and publish the
    ones that changed. Returns False, publishing nothing, when no open page could look different."""
    parts = sorted({p for w in what for p in _PARTS_FOR.get(w, ())})
    # Two collectors finishing together must not publish an older version last.
    with redis.lock(_LOCK, timeout=60, blocking_timeout=30):
        fresh: dict[str, bytes] = {}
        with session_factory() as session:
            for rng in RANGE_DAYS:
                for part in parts:
                    for audience in AUDIENCES:
                        entry = _entry(part, rng, audience)
                        if entry not in fresh:
                            fresh[entry] = _render(session, part, rng, audience, now)
        last = {}
        if fresh:
            stored = redis.hmget(_LAST, list(fresh))
            last = {e: gzip.decompress(b) for e, b in zip(fresh, stored, strict=True) if b is not None}
        dash: dict = {}
        for rng in RANGE_DAYS:
            for audience in AUDIENCES:
                changed = [p for p in parts if last.get(e := _entry(p, rng, audience)) != fresh[e]]
                data = {p: _pushed(p, audience, last.get(e := _entry(p, rng, audience)), fresh[e]) for p in changed}
                dash.setdefault(rng, {})[audience] = {
                    "changed": changed, "data": {p: d for p, d in data.items() if d is not None},
                }
        if not any("geo" in block["changed"] for by_range in dash.values() for block in by_range.values()):
            what = [w for w in what if w != "geo"]
        with redis.pipeline() as pipe:
            for entry, body in fresh.items():
                packed = gzip.compress(body, 6, mtime=0)
                pipe.set(_PREFIX + entry, packed, ex=CACHE_TTL_S)
                pipe.hset(_LAST, entry, packed)
            pipe.execute()
        if not what:
            return False
        live.publish(redis, what, now=now, seq=redis.incr(_PREFIX + "seq"), dash=dash)
        return True
