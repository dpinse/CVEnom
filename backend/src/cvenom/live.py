"""Live-update notifications over Redis pub/sub (publisher side; sync for Celery)."""

from __future__ import annotations

import json
from datetime import datetime, timezone

from sqlalchemy import exists, func, select

from cvenom.collectors.base import CollectorResult
from cvenom.models import Cve, CveEvent, Story

CHANNEL = "cvenom:live"


def what_changed(result: CollectorResult) -> list[str]:
    what: set[str] = set()
    if result.cves:
        what.add("lanes")
    if result.stories:
        what.update(("stories", "lanes"))  # stories drive LOUD
    if result.geo_events:
        what.add("geo")
    if result.indicators:
        what.add("indicators")
    if result.actors:
        what.add("actors")
    return sorted(what)


def drop_unchanged(session, what: list[str]) -> list[str]:
    """Collectors re-send records we already have. Inside the ingest's transaction, now() is its
    start time, so rows stamped with it are the ones it wrote."""
    def wrote(col) -> bool:
        return bool(session.scalar(select(exists().where(col == func.now()))))

    keep = set(what)
    if "stories" in keep and not wrote(Story.created_at):
        keep.discard("stories")
    if "lanes" in keep and "stories" not in keep and not (wrote(Cve.updated_at) or wrote(CveEvent.created_at)):
        keep.discard("lanes")
    return sorted(keep)


def publish(
    redis_client, what: list[str], *, now: datetime | None = None, seq: int | None = None, dash: dict | None = None
) -> None:
    """``seq`` counts messages, so a tab can tell it missed one; ``dash``: see api/dashboard.py."""
    now = now if now is not None else datetime.now(timezone.utc)
    payload = {"type": "updated", "what": sorted(set(what)), "at": now.astimezone(timezone.utc).isoformat()}
    if dash is not None:
        payload.update(seq=seq, dash=dash)
    redis_client.publish(CHANNEL, json.dumps(payload))
