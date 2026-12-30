from collections.abc import Iterator
from contextlib import contextmanager
from datetime import UTC, datetime
from functools import lru_cache

from sqlalchemy import Engine, create_engine
from sqlalchemy.orm import Session, sessionmaker

from cvenom.config import get_settings
from cvenom.models import Cve
from cvenom.schemas import MAX_AFFECTED_VERSIONS, MAX_POCS, NormalizedCve
from cvenom.vendors import derive_keys, merge_keys


POOL_SIZE = 5
MAX_OVERFLOW = 10
# API requests using the database at once (deps.db_slot). Below the pool's size: a request that waits
# for a connection holds a worker thread, and the connection's holder needs a thread to give it back,
# so without this a burst deadlocks. The rest of the pool serves the WebSocket's token checks.
API_DB_SLOTS = POOL_SIZE + MAX_OVERFLOW - 3


@lru_cache
def get_engine() -> Engine:
    # hide_parameters: DB errors (logged) never echo bound values such as emails/hashes.
    return create_engine(get_settings().database_url, pool_pre_ping=True, hide_parameters=True,
                         pool_size=POOL_SIZE, max_overflow=MAX_OVERFLOW)


@lru_cache
def get_sessionmaker() -> sessionmaker[Session]:
    return sessionmaker(bind=get_engine(), expire_on_commit=False)


@contextmanager
def session_scope() -> Iterator[Session]:
    session = get_sessionmaker()()
    try:
        yield session
        session.commit()
    except Exception:
        session.rollback()
        raise
    finally:
        session.close()


# Fields overwritten only when the incoming value is not None.
_MERGE_FIELDS = (
    "published", "cvss", "epss", "epss_percentile", "summary",
    "cvss_vector", "cvss_severity", "last_modified", "nuclei_url",
)

# KEV catalog detail: a non-null incoming value overwrites only when it comes from
# CISA or the stored value is NULL (CISA beats VulnCheck, as with kev_source).
_KEV_DETAIL_FIELDS = ("kev_name", "kev_action", "kev_due", "kev_notes")

# Lists replaced wholesale whenever the incoming value is not None (None = not provided).
_LIST_FIELDS = ("cwes", "references")

def _merge_per_source(existing: list[dict], incoming: list[dict], cap: int) -> list[dict]:
    """Replace per source: drop stored entries whose source is in ``incoming``, append it.

    Deduped on the whole entry, in order, capped at ``cap``.
    """
    sources = {e.get("source") for e in incoming}
    if "NVD" in sources:  # NVD's own product list supersedes the publisher's
        sources.add("CNA")
    out: list[dict] = []
    seen: set[tuple] = set()
    for entry in [e for e in existing if e.get("source") not in sources] + list(incoming):
        key = tuple(sorted(entry.items()))
        if key not in seen:
            seen.add(key)
            out.append(entry)
    return out[:cap]


# kev_source with precedence: an incoming non-CISA source never replaces CISA.
_KEV_SOURCE_CISA = "cisa"


def upsert_cve(session: Session, data: NormalizedCve) -> Cve:
    """Insert or merge a CVE by id.

    Only non-null incoming fields overwrite; kev, poc_badge and patch_available
    are sticky (never True to False); kev_added keeps the EARLIEST date seen;
    kev_source "cisa" is never replaced by another source; affected is
    unioned, preserving order. KEV details (name/action/due/notes) prefer CISA
    and otherwise only fill NULLs; kev_ransomware is sticky True; cwes,
    references and ssvc are replaced when provided (not None).
    """
    row = session.get(Cve, data.cve_id)
    if row is not None and data.patch_available and row.patch_available is not True:
        row.patched_at = datetime.now(UTC)
    if row is None:
        row = Cve(cve_id=data.cve_id, kev=False, poc_badge=False, affected=[], summary="",
                  cwes=[], references=[], affected_versions=[], pocs=[], vendor_keys=[])
        session.add(row)
    if row.cvss is None and data.cvss is not None:
        row.scored_at = datetime.now(UTC)
    for field in _MERGE_FIELDS:
        value = getattr(data, field)
        if value is not None and value != "":
            setattr(row, field, value)
    if data.kev_added is not None:
        row.kev_added = data.kev_added if row.kev_added is None else min(row.kev_added, data.kev_added)
    if data.kev_source and not (
        row.kev_source == _KEV_SOURCE_CISA and data.kev_source != _KEV_SOURCE_CISA
    ):
        row.kev_source = data.kev_source
    for field in _KEV_DETAIL_FIELDS:
        value = getattr(data, field)
        if value is not None and (data.kev_source == _KEV_SOURCE_CISA or getattr(row, field) is None):
            setattr(row, field, value)
    if data.kev_ransomware is not None:
        row.kev_ransomware = row.kev_ransomware is True or data.kev_ransomware
    for field in _LIST_FIELDS:
        value = getattr(data, field)
        if value is not None:
            setattr(row, field, [v.model_dump() if hasattr(v, "model_dump") else v for v in value])
    if data.ssvc is not None:
        row.ssvc = data.ssvc.model_dump()
    if data.affected_versions is not None:
        row.affected_versions = _merge_per_source(
            list(row.affected_versions or []), [a.model_dump() for a in data.affected_versions],
            MAX_AFFECTED_VERSIONS,
        )
    if data.pocs is not None:
        row.pocs = _merge_per_source(list(row.pocs or []), [p.model_dump() for p in data.pocs], MAX_POCS)
    if data.patch_available is not None:
        # Sticky True: one source saying "fixed" is not undone by a later "no fix".
        row.patch_available = row.patch_available is True or data.patch_available
    row.kev = bool(row.kev) or data.kev
    row.poc_badge = bool(row.poc_badge) or data.poc_badge
    existing = list(row.affected or [])
    row.affected = existing + [a for a in dict.fromkeys(data.affected) if a not in existing]
    keys = merge_keys(row.vendor_keys, {*data.vendor_keys, *derive_keys(row.affected_versions, row.references)})
    if keys != row.vendor_keys:
        row.vendor_keys = keys
    session.flush()
    return row
