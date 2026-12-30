"""Celery app, collector tasks, and beat schedule."""

from __future__ import annotations

import asyncio
import logging
import threading
import time
import traceback
import uuid
from datetime import datetime, timedelta, timezone
from functools import partial
from pathlib import Path
from typing import Any, Protocol

import httpx
from celery import Celery
from celery.schedules import crontab
from celery.signals import worker_process_init, worker_ready
from sqlalchemy import delete, exists, func, or_, select

from cvenom.collectors import (  # noqa: F401  (register)
    abusech, advisories, blocklists, cfradar, circl, dshield, epss, epss_history, exploitdb, hibp, kev, malwarebazaar,
    metasploit, misp_actors, news, nuclei, nvd, osv, pocgithub, ransomware, urlhaus, vendor_advisories,
    vulncheck,
)
from cvenom.collectors.base import REGISTRY
from cvenom.config import get_settings
from cvenom.db import get_engine, session_scope
from cvenom import live, secretbox
from cvenom.alerts.brief import send_due
from cvenom.alerts.dispatch import dispatch_once
from cvenom.alerts.sinks import build_sinks
from cvenom.alerts.vendors import send_alerts
from cvenom.models import (
    AlertDelivery, AlertEvent, CollectorRun, Cve, Invite, SigningKey, UserSession, WatchAlert,
)
from cvenom.geoip import ASN_FILE, COUNTRY_FILE, refresh_geoip
from cvenom.pipeline import ingest, persist_events, purge_old_geo_events, purge_old_indicators

log = logging.getLogger(__name__)

LOCK_PREFIX = "cvenom:lock:"
# A held lock lives this long and its holder keeps renewing it, so a worker killed mid-run
# (deploy, crash) blocks the next run for a minute at most.
LOCK_LEASE = 60
LOCK_RENEW_EVERY = LOCK_LEASE / 3
# Each incremental window starts this long before the previous run started, so a
# record published/modified late (or with source-side clock skew) is not missed.
# Upserts are idempotent, so the overlap is free.
WINDOW_OVERLAP = timedelta(hours=1)

celery_app = Celery("cvenom", broker=get_settings().redis_url)
celery_app.conf.update(
    task_serializer="json",
    accept_content=["json"],
    result_serializer="json",
    timezone="UTC",
    enable_utc=True,
)


class CollectorLock(Protocol):
    def acquire(self, name: str, ttl: int) -> bool: ...

    def release(self, name: str) -> None: ...


_RELEASE_LUA = (
    "if redis.call('get', KEYS[1]) == ARGV[1] then "
    "return redis.call('del', KEYS[1]) else return 0 end"
)
_RENEW_LUA = (
    "if redis.call('get', KEYS[1]) == ARGV[1] then "
    "return redis.call('expire', KEYS[1], ARGV[2]) else return 0 end"
)


# One lazily-created client (one connection pool) shared by every default lock,
# so per-run RedisLock instances don't each open and leak a pool.
_redis_client: Any = None
_redis_client_guard = threading.Lock()


def _default_redis_client() -> Any:
    global _redis_client
    if _redis_client is None:
        with _redis_client_guard:
            if _redis_client is None:
                import redis

                _redis_client = redis.Redis.from_url(
                    get_settings().redis_url, socket_timeout=5, socket_connect_timeout=5)
    return _redis_client


class RedisLock:
    """Per-collector lock: SET NX EX, renewed by a thread until released or ``ttl`` seconds have
    passed (so a hung run cannot hold it forever); release deletes only if we still hold it."""

    def __init__(self, client: Any = None) -> None:
        self._client = client  # injectable (tests); None -> shared module client
        self._token = uuid.uuid4().hex
        self._stop = threading.Event()

    @property
    def client(self) -> Any:
        return self._client if self._client is not None else _default_redis_client()

    def acquire(self, name: str, ttl: int) -> bool:
        deadline = time.monotonic() + ttl
        if not self.client.set(LOCK_PREFIX + name, self._token, nx=True, ex=min(ttl, LOCK_LEASE)):
            return False
        self._stop = threading.Event()
        threading.Thread(
            target=self._renew, args=(name, deadline, self._stop), name=f"lock-{name}", daemon=True
        ).start()
        return True

    def _renew(self, name: str, deadline: float, stop: threading.Event) -> None:
        while not stop.wait(LOCK_RENEW_EVERY):
            left = int(deadline - time.monotonic())
            if left <= 0:
                return
            try:
                if not self.client.eval(
                    _RENEW_LUA, 1, LOCK_PREFIX + name, self._token, min(left, LOCK_LEASE)
                ):
                    if not stop.is_set():
                        log.warning("lock for %s was lost during the run", name)
                    return
            except Exception as exc:  # Redis hiccup: the lease outlives two missed renewals
                log.warning("lock renewal failed for %s: %s", name, type(exc).__name__)

    def release(self, name: str) -> None:
        self._stop.set()
        # Atomic compare-and-delete: never delete another worker's lock.
        self.client.eval(_RELEASE_LUA, 1, LOCK_PREFIX + name, self._token)


def _release(lock: CollectorLock, name: str) -> None:
    """Release, never raise: the run's result is already committed, and the TTL frees the lock."""
    try:
        lock.release(name)
    except Exception as exc:
        log.warning("lock release failed for %s: %s", name, type(exc).__name__)


def _publish_live(what: list[str], session_factory=session_scope) -> bool:
    """False: nothing any page shows has changed, so nothing was sent."""
    from cvenom.api import dashboard  # the API package; only needed once data has arrived

    redis = _default_redis_client()
    try:
        return dashboard.refresh(session_factory, redis, what, datetime.now(timezone.utc))
    except Exception as exc:
        log.warning("dashboard refresh failed: %s", type(exc).__name__)
        live.publish(redis, what)  # tabs fetch everything themselves
        return True


def run_collector(name: str, *, session_factory=session_scope, lock: CollectorLock | None = None,
                  publisher=None) -> dict:
    cls = REGISTRY[name]
    lock = lock if lock is not None else RedisLock()
    summary = {"collector": name, "ok": False, "cves": 0, "stories": 0, "events": [], "events_persisted": 0, "skipped": False,
               "published": False}
    # The Redis lock is the cheap skip; the row lock (FOR UPDATE) below is the
    # correctness guarantee. It is held for at most 2x cadence, so a slow run rarely outlives it.
    if not lock.acquire(name, 2 * cls.cadence_seconds):
        log.info("collector %s already running; skipping", name)
        summary["skipped"] = True
        return summary
    try:
        started_at = datetime.now(timezone.utc)
        # The DB session stays open during the network fetch by design
        # (single-transaction decision).
        with session_factory() as session:
            row = session.get(CollectorRun, name, with_for_update=True)
            if row is None:
                row = CollectorRun(collector=name, last_run=None, state={})
                session.add(row)
            since = row.last_run - WINDOW_OVERLAP if row.last_run is not None else None
            state = dict(row.state or {})
            enrich_only = getattr(cls, "enrich_only", False)
            if enrich_only:
                # Lets enrich-only collectors (EPSS) notice newly created CVE rows.
                state["cve_count"] = session.scalar(select(func.count()).select_from(Cve))
            cls.prepare(session, state)
            collector = cls(since=since, state=state)
            try:
                # Overall deadline: httpx timeouts are per read, so a trickling upstream could
                # hold the worker forever. cadence < the lock's limit (2x cadence), so no run overlaps.
                result = asyncio.run(asyncio.wait_for(collector.run(), cls.cadence_seconds))
            except TimeoutError as exc:
                collector.last_error = exc
                log.error("collector %s exceeded its %ss deadline", name, cls.cadence_seconds)
            if collector.last_error is not None:
                log.error("collector %s failed; window not advanced", name)
                if row in session.new:
                    session.expunge(row)
                return summary
            events = ingest(session, result, enrich_only=enrich_only, collector=name)
            # Outbox: same transaction as the data and the seen-state.
            persisted = persist_events(session, events, source_default=name)
            row.last_run = started_at
            row.state = collector.state
            what = live.drop_unchanged(session, live.what_changed(result))
        summary.update(ok=True, cves=len(result.cves), stories=len(result.stories), events=events,
                       events_persisted=persisted)
        if what:  # after commit; best effort, never changes the result
            try:
                publish = publisher or partial(_publish_live, session_factory=session_factory)
                summary["published"] = publish(what) is not False
            except Exception as exc:
                log.warning("live publish failed: %s", type(exc).__name__)
        return summary
    finally:
        _release(lock, name)


@celery_app.task(name="cvenom.tasks.run_collector_task")
def run_collector_task(name: str) -> dict:
    return run_collector(name)


GEOIP_LOCK = "maintenance-geoip"
PURGE_GEO_LOCK = "maintenance-purge-geo"
MAINTENANCE_LOCK_TTL = 3600


GEOIP_MAX_AGE = timedelta(days=7)


def _geoip_fresh(directory) -> bool:
    """True when every expected GeoIP DB file exists and is younger than GEOIP_MAX_AGE."""
    cutoff = time.time() - GEOIP_MAX_AGE.total_seconds()
    for name in (COUNTRY_FILE, ASN_FILE):
        try:
            if (Path(directory) / name).stat().st_mtime < cutoff:
                return False
        except OSError:
            return False
    return True


def refresh_geoip_job(*, lock: CollectorLock | None = None, force: bool = False) -> dict:
    lock = lock if lock is not None else RedisLock()
    if not lock.acquire(GEOIP_LOCK, MAINTENANCE_LOCK_TTL):
        log.info("geoip refresh already running; skipping")
        return {"skipped": True}
    try:
        settings = get_settings()
        if not force and _geoip_fresh(settings.geoip_dir):
            return {"ok": True, "skipped": "fresh"}
        provider = asyncio.run(refresh_geoip(settings.geoip_dir, settings))
        return {"ok": True, "provider": provider}
    except Exception as exc:
        # No message/traceback: httpx errors embed the (presigned) download URL.
        if isinstance(exc, httpx.HTTPStatusError):
            log.warning("geoip refresh failed: %s (HTTP %s)", type(exc).__name__,
                        exc.response.status_code)
        else:
            log.warning("geoip refresh failed: %s", type(exc).__name__)
        return {"ok": False}
    finally:
        _release(lock, GEOIP_LOCK)


def purge_geo_job(*, session_factory=session_scope, lock: CollectorLock | None = None,
                  now: datetime | None = None) -> dict:
    lock = lock if lock is not None else RedisLock()
    if not lock.acquire(PURGE_GEO_LOCK, MAINTENANCE_LOCK_TTL):
        log.info("geo purge already running; skipping")
        return {"skipped": True}
    try:
        now = now if now is not None else datetime.now(timezone.utc)
        with session_factory() as session:
            deleted = purge_old_geo_events(session, now, days=get_settings().geo_retention_days)
            indicators = purge_old_indicators(
                session, now, days=get_settings().indicator_retention_days)
        return {"ok": True, "deleted": deleted, "indicators_deleted": indicators}
    finally:
        _release(lock, PURGE_GEO_LOCK)


@celery_app.task(name="cvenom.tasks.refresh_geoip_task")
def refresh_geoip_task() -> dict:
    return refresh_geoip_job()


@worker_ready.connect
def bootstrap_geoip(*args: Any, **kwargs: Any) -> None:
    """Fetch GeoIP databases at worker start; the freshness check keeps repeats cheap."""
    try:
        refresh_geoip_task.delay()
    except Exception as exc:
        log.warning("geoip bootstrap enqueue failed: %s", type(exc).__name__)


def _collector_last_runs() -> dict[str, datetime | None]:
    """last_run of every recorded collector, in one query."""
    with session_scope() as session:
        return dict(session.execute(select(CollectorRun.collector, CollectorRun.last_run)).all())


def _lock_held(name: str) -> bool:
    try:
        return bool(_default_redis_client().exists(LOCK_PREFIX + name))
    except Exception as exc:
        log.warning("lock lookup failed for %s: %s", name, type(exc).__name__)
        return False


@worker_ready.connect
def bootstrap_collectors(*args: Any, **kwargs: Any) -> None:
    """At worker start, queue a run of every registered collector that is stale: never run
    (no row or NULL last_run) or last run longer ago than its cadence. A fresh deploy fills in
    at once, while a restart or hot-reload loop only re-runs what is due. If the database is
    unreachable nothing is queued (beat still covers it). The per-collector Redis lock still
    prevents double runs; collectors without a key skip as usual. A lock still held may be one the
    previous worker left when it was killed: that run is queued for after its lease ends."""
    try:
        last_runs = _collector_last_runs()
    except Exception as exc:
        log.warning("collector bootstrap skipped, last_run lookup failed: %s", type(exc).__name__)
        return
    now = datetime.now(timezone.utc)
    for name, cls in list(REGISTRY.items()):
        last = last_runs.get(name)
        if last is not None and now - last < timedelta(seconds=cls.cadence_seconds):
            continue
        try:
            if _lock_held(name):
                run_collector_task.apply_async((name,), countdown=LOCK_LEASE + 5)
            else:
                run_collector_task.delay(name)
        except Exception as exc:
            log.warning("collector bootstrap enqueue failed for %s: %s", name, type(exc).__name__)


@worker_ready.connect
def check_secrets_key(*args: Any, **kwargs: Any) -> None:
    """Surface a missing/invalid SECRETS_KEY at worker start (log only: collectors
    do not need it; webhook deliveries defer until it is fixed)."""
    try:
        secretbox.check_key()
    except Exception as exc:
        log.error("SECRETS_KEY unusable: %s", type(exc).__name__)


@worker_process_init.connect
def reset_db_engine_after_fork(*args: Any, **kwargs: Any) -> None:
    """Drop pooled connections inherited from the parent so forked children never share sockets."""
    try:
        get_engine().dispose(close=False)
    except Exception as exc:
        log.warning("db engine reset after fork failed: %s", type(exc).__name__)


@celery_app.task(name="cvenom.tasks.purge_geo_task")
def purge_geo_task() -> dict:
    return purge_geo_job()


ALERTS_DISPATCH_LOCK = "alerts-dispatch"
ALERTS_DISPATCH_TTL = 120
PURGE_SESSIONS_LOCK = "maintenance-purge-sessions"
SESSION_RETENTION = timedelta(days=7)
INVITE_EXPIRED_RETENTION = timedelta(days=7)
INVITE_USED_RETENTION = timedelta(days=30)
SIGNING_KEY_EXTRA_RETENTION = timedelta(days=1)  # beyond the verification grace window
BRIEF_EMAIL_LOCK = "brief-email"
BRIEF_EMAIL_EVERY = 600
VENDOR_ALERTS_LOCK = "vendor-alerts"
VENDOR_ALERTS_EVERY = 300
ALERT_EVENT_RETENTION = timedelta(days=30)
ALERT_DELIVERY_RETENTION = timedelta(days=90)


def alerts_dispatch_job(*, lock: CollectorLock | None = None, session_factory=session_scope,
                        sinks=None, now: datetime | None = None) -> dict:
    lock = lock if lock is not None else RedisLock()
    if not lock.acquire(ALERTS_DISPATCH_LOCK, ALERTS_DISPATCH_TTL):
        log.info("alerts dispatch already running; skipping")
        return {"skipped": True}
    try:
        now = now if now is not None else datetime.now(timezone.utc)
        sinks = sinks if sinks is not None else build_sinks()
        return {"ok": True, **dispatch_once(session_factory, now, sinks)}
    except Exception as exc:
        log.error("alerts dispatch failed: %s\n%s", type(exc).__name__,
                  "".join(traceback.format_tb(exc.__traceback__)))
        return {"ok": False}
    finally:
        _release(lock, ALERTS_DISPATCH_LOCK)


def brief_email_job(*, lock: CollectorLock | None = None, session_factory=session_scope,
                    now: datetime | None = None) -> dict:
    lock = lock if lock is not None else RedisLock()
    if not lock.acquire(BRIEF_EMAIL_LOCK, BRIEF_EMAIL_EVERY):
        log.info("brief email already running; skipping")
        return {"skipped": True}
    try:
        return {"ok": True, **send_due(session_factory, now or datetime.now(timezone.utc))}
    finally:
        _release(lock, BRIEF_EMAIL_LOCK)


def vendor_alerts_job(*, lock: CollectorLock | None = None, session_factory=session_scope,
                      now: datetime | None = None) -> dict:
    lock = lock if lock is not None else RedisLock()
    if not lock.acquire(VENDOR_ALERTS_LOCK, VENDOR_ALERTS_EVERY):
        log.info("vendor alerts already running; skipping")
        return {"skipped": True}
    try:
        return {"ok": True, **send_alerts(session_factory, now or datetime.now(timezone.utc))}
    finally:
        _release(lock, VENDOR_ALERTS_LOCK)


def _purge_rows(session, now: datetime) -> dict:
    counts: dict[str, int] = {}
    cutoff = now - SESSION_RETENTION
    counts["sessions"] = session.execute(delete(UserSession).where(
        or_(UserSession.expires_at < cutoff, UserSession.revoked_at < cutoff))).rowcount
    counts["invites"] = session.execute(delete(Invite).where(or_(
        Invite.expires_at < now - INVITE_EXPIRED_RETENTION,
        Invite.used_at < now - INVITE_USED_RETENTION))).rowcount
    # Past the verification grace window (access TTL + 1 h) plus a day: no token
    # signed by these keys can verify any more. Active keys are never touched.
    grace = timedelta(minutes=get_settings().access_ttl_minutes) + timedelta(hours=1)
    counts["signing_keys"] = session.execute(delete(SigningKey).where(
        SigningKey.retired_at < now - grace - SIGNING_KEY_EXTRA_RETENTION)).rowcount
    # Deliveries first: a sent/failed delivery older than 90 d. Pending ones are
    # never purged (the dispatcher expires them after 7 d).
    counts["alert_deliveries"] = session.execute(delete(AlertDelivery).where(
        AlertDelivery.status.in_(("sent", "failed")),
        AlertDelivery.created_at < now - ALERT_DELIVERY_RETENTION)).rowcount
    # Same window: until then the row is what stops a second email about the same CVE.
    counts["watch_alerts"] = session.execute(delete(WatchAlert).where(
        WatchAlert.created_at < now - ALERT_DELIVERY_RETENTION)).rowcount
    # alert_delivery.event_id cascades on delete, so an event is purged only once
    # NO delivery references it (stricter than "no pending delivery"): deleting it
    # earlier would also drop sent/failed history still inside its 90 d window.
    counts["alert_events"] = session.execute(delete(AlertEvent).where(
        AlertEvent.processed_at < now - ALERT_EVENT_RETENTION,
        ~exists().where(AlertDelivery.event_id == AlertEvent.id))).rowcount
    return counts


def purge_sessions_job(*, lock: CollectorLock | None = None, session_factory=session_scope,
                       now: datetime | None = None) -> dict:
    """Daily retention: sessions, invites, retired signing keys, alert outbox
    events and delivery history (name kept for beat/lock continuity)."""
    lock = lock if lock is not None else RedisLock()
    if not lock.acquire(PURGE_SESSIONS_LOCK, MAINTENANCE_LOCK_TTL):
        log.info("session purge already running; skipping")
        return {"skipped": True}
    try:
        now = now if now is not None else datetime.now(timezone.utc)
        with session_factory() as session:
            counts = _purge_rows(session, now)
        return {"ok": True, **counts}
    finally:
        _release(lock, PURGE_SESSIONS_LOCK)


@celery_app.task(name="cvenom.tasks.alerts_dispatch_task")
def alerts_dispatch_task() -> dict:
    return alerts_dispatch_job()


@celery_app.task(name="cvenom.tasks.brief_email_task")
def brief_email_task() -> dict:
    return brief_email_job()


@celery_app.task(name="cvenom.tasks.vendor_alerts_task")
def vendor_alerts_task() -> dict:
    return vendor_alerts_job()


@celery_app.task(name="cvenom.tasks.purge_sessions_task")
def purge_sessions_task() -> dict:
    return purge_sessions_job()


beat_schedule = {
    f"collect-{n}": {
        "task": run_collector_task.name,
        "schedule": cls.cadence_seconds,
        "args": (n,),
        # Drop a queued run once the next one is due: a down worker must not build a backlog.
        "options": {"expires": cls.cadence_seconds},
    }
    for n, cls in REGISTRY.items()
}
beat_schedule["maintenance-geoip"] = {"task": refresh_geoip_task.name, "schedule": crontab(minute=17, hour="*/6"),
                                      "options": {"expires": 6 * 3600}}
beat_schedule["maintenance-purge-geo"] = {"task": purge_geo_task.name, "schedule": crontab(minute=23),
                                          "options": {"expires": 3600}}
# expires: if workers are down, stale 60 s ticks are discarded instead of piling up.
beat_schedule["alerts-dispatch"] = {"task": alerts_dispatch_task.name, "schedule": 60.0,
                                    "options": {"expires": 55}}
beat_schedule["brief-email"] = {"task": brief_email_task.name, "schedule": BRIEF_EMAIL_EVERY,
                                "options": {"expires": BRIEF_EMAIL_EVERY}}
beat_schedule["vendor-alerts"] = {"task": vendor_alerts_task.name, "schedule": VENDOR_ALERTS_EVERY,
                                  "options": {"expires": VENDOR_ALERTS_EVERY}}
beat_schedule["maintenance-purge-sessions"] = {"task": purge_sessions_task.name, "schedule": crontab(minute=41, hour=3),
                                               "options": {"expires": 24 * 3600}}
celery_app.conf.beat_schedule = beat_schedule
