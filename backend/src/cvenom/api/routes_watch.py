"""Vendor and CVE watchlist (signed-in, private to each user) and the daily brief."""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Annotated
from zoneinfo import available_timezones

from fastapi import APIRouter, Depends, HTTPException, Query, Request, Response
from pydantic import AwareDatetime, BaseModel, ConfigDict, Field
from sqlalchemy import delete, func, select
from sqlalchemy.orm import Session

from cvenom.models import Cve, FollowedCve, User, WatchItem
from cvenom.readmodels import cve_item, last_seen_map, product_label
from cvenom.schemas import CVE_ID_RE, NOT_NEWS
from cvenom.vendors import product_key, vendor_key, vendor_label, vendor_pred
from cvenom.watch import build_brief, followed_cves, watch_counts, watch_items

from .deps import RESTRICTED_SOURCES, SessionDep, current_user, public_or_user, require_user, restricted_sources
from .ratelimit import rate_limit
from .routes_read import _loud_since, _recent_counts, _utf8_query
from .schemas_api import BriefEmailOut, BriefOut, FollowedCveOut, VendorAlertsOut, VendorOut, WatchItemOut

MAX_WATCH_ITEMS = 50
MAX_FOLLOWED_CVES = 200
VENDOR_RESULTS = 20
MAX_ID = 2**31 - 1

# The limiter precedes the auth dependencies (see routes_read).
router = APIRouter(
    prefix="/api",
    dependencies=[Depends(_utf8_query), Depends(rate_limit("read")), Depends(public_or_user)],
)


class WatchIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    vendor: str = Field(min_length=1, max_length=128)
    product: str = Field(default="", max_length=128)


class BriefEmailIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    hour: int | None = Field(ge=0, le=23)
    tz: str = Field(max_length=64)


class VendorAlertsIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    enabled: bool


class SeenIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    until: AwareDatetime


def _error(status: int, error: str) -> HTTPException:
    return HTTPException(status_code=status, detail={"error": error})


def _watch_json(session: Session, w: WatchItem, now: datetime) -> dict:
    return {
        "id": w.id, "vendor": w.vendor, "product": w.product, "label": w.label,
        **watch_counts(session, w, now),
    }


@router.get("/vendors", response_model=list[VendorOut])
def vendors(
    q: Annotated[str, Query(max_length=128)] = "",
    session: Session = SessionDep,
    user: User = Depends(require_user),
) -> list[dict]:
    """Vendors seen in the data: names starting with ``q`` first, then by number of CVEs."""
    key = vendor_key(q)
    if q.strip() and not key:
        return []
    names = select(func.unnest(Cve.vendor_keys).label("k")).subquery()
    stmt = select(names.c.k, func.count().label("n")).where(func.strpos(names.c.k, ":") == 0)
    if key:
        stmt = stmt.where(func.strpos(names.c.k, key) > 0)
    rows = session.execute(
        stmt.group_by(names.c.k)
        .order_by(func.starts_with(names.c.k, key).desc(), func.count().desc(), names.c.k)
        .limit(VENDOR_RESULTS)
    ).all()
    return [{"vendor": k, "label": vendor_label(session, k), "cves": n} for k, n in rows]


@router.get("/watchlist", response_model=list[WatchItemOut])
def list_watch(session: Session = SessionDep, user: User = Depends(require_user)) -> list[dict]:
    now = datetime.now(UTC)
    return [_watch_json(session, w, now) for w in watch_items(session, user)]


@router.post("/watchlist", response_model=WatchItemOut, status_code=201)
def add_watch(body: WatchIn, session: Session = SessionDep, user: User = Depends(require_user)) -> dict:
    vendor, product = vendor_key(body.vendor), product_key(body.product)
    if not vendor or (body.product.strip() and not product):
        raise _error(422, "validation_error")
    # A name nothing matches would be followed in silence forever: say so now.
    if session.scalar(select(Cve.cve_id).where(vendor_pred(vendor, product)).limit(1)) is None:
        raise _error(404, "no_match")
    # Lock the user row so parallel adds cannot both pass the limit.
    session.execute(select(User.id).where(User.id == user.id).with_for_update())
    mine = watch_items(session, user)
    if any((w.vendor, w.product) == (vendor, product) for w in mine):
        raise _error(409, "already_following")
    if len(mine) >= MAX_WATCH_ITEMS:
        raise _error(409, "watchlist_full")
    item = WatchItem(user_id=user.id, vendor=vendor, product=product, label=vendor_label(session, vendor)[:200])
    session.add(item)
    session.flush()
    return _watch_json(session, item, datetime.now(UTC))


@router.delete("/watchlist/{item_id}", status_code=204)
def remove_watch(item_id: int, session: Session = SessionDep, user: User = Depends(require_user)) -> Response:
    item = session.get(WatchItem, item_id) if 0 < item_id <= MAX_ID else None
    if item is None or item.user_id != user.id:
        raise _error(404, "not_found")
    session.delete(item)
    return Response(status_code=204)


@router.get("/watchlist/cves", response_model=list[FollowedCveOut])
def list_followed(session: Session = SessionDep, user: User = Depends(require_user)) -> list[dict]:
    return [
        {
            "cve_id": c.cve_id, "product": product_label(c), "summary": c.summary, "cvss": c.cvss, "kev": c.kev,
            "kev_due": c.kev_due, "poc_badge": c.poc_badge, "patch_available": c.patch_available,
        }
        for c in followed_cves(session, user)
    ]


@router.put("/watchlist/cves/{cve_id}", status_code=204)
def follow_cve(cve_id: str, session: Session = SessionDep, user: User = Depends(require_user)) -> Response:
    if not CVE_ID_RE.fullmatch(cve_id) or session.get(Cve, cve_id) is None:
        raise _error(404, "not_found")
    # Lock the user row so parallel adds cannot both pass the limit.
    session.execute(select(User.id).where(User.id == user.id).with_for_update())
    mine = set(session.scalars(select(FollowedCve.cve_id).where(FollowedCve.user_id == user.id)))
    if cve_id not in mine:
        if len(mine) >= MAX_FOLLOWED_CVES:
            raise _error(409, "watchlist_full")
        session.add(FollowedCve(user_id=user.id, cve_id=cve_id))
    return Response(status_code=204)


@router.delete("/watchlist/cves/{cve_id}", status_code=204)
def unfollow_cve(cve_id: str, session: Session = SessionDep, user: User = Depends(require_user)) -> Response:
    if CVE_ID_RE.fullmatch(cve_id):
        session.execute(delete(FollowedCve).where(FollowedCve.user_id == user.id, FollowedCve.cve_id == cve_id))
    return Response(status_code=204)


@router.get("/brief", response_model=BriefOut)
def brief(session: Session = SessionDep, user: User | None = Depends(current_user)) -> dict:
    now = datetime.now(UTC)
    # Ransomware victim posts are a feed of their own, hundreds a day: never brief headlines.
    data = build_brief(session, user, now, NOT_NEWS | RESTRICTED_SOURCES)
    hidden = restricted_sources(user)
    ids = list({c.cve_id for s in data["sections"].values() for c in s["rows"]})
    counts = _recent_counts(session, ids, _loud_since(), hidden | NOT_NEWS)
    seen = last_seen_map(session, ids, hidden)
    labels = {w.vendor: w.label for w in data["items"]}

    def row(c: Cve, *, mine: bool) -> dict:
        follows = [labels[k] for k in c.vendor_keys if k in labels] if mine else []
        return {
            **cve_item(c, counts.get(c.cve_id, 0), seen.get(c.cve_id)),
            "kev_due": c.kev_due,
            "reasons": data["reasons"][c.cve_id],
            "follows": follows,
            "runs": data["runs"].get(c.cve_id, []) if mine else [],
        }

    return {
        "since": data["since"],
        "generated_at": now,
        "watching": data["watching"],
        "stories": data["stories"],
        "breaches": data["breaches"],
        **{
            name: {"total": s["total"], "items": [row(c, mine=name in ("followed", "vendors")) for c in s["rows"]]}
            for name, s in data["sections"].items()
        },
    }


def _can_email(settings) -> bool:
    return bool(settings.smtp_host and settings.smtp_from_addr)


@router.get("/watchlist/alerts", response_model=VendorAlertsOut)
def get_vendor_alerts(request: Request, user: User = Depends(require_user)) -> dict:
    return {"enabled": user.vendor_alerts, "available": _can_email(request.app.state.settings)}


@router.put("/watchlist/alerts", response_model=VendorAlertsOut)
def set_vendor_alerts(
    body: VendorAlertsIn, request: Request, session: Session = SessionDep, user: User = Depends(require_user)
) -> dict:
    user.vendor_alerts = body.enabled
    return {"enabled": user.vendor_alerts, "available": _can_email(request.app.state.settings)}


def _email_json(user: User, settings) -> dict:
    return {"hour": user.brief_hour, "tz": user.brief_tz, "available": _can_email(settings)}


@router.get("/brief/email", response_model=BriefEmailOut)
def get_brief_email(request: Request, user: User = Depends(require_user)) -> dict:
    return _email_json(user, request.app.state.settings)


@router.put("/brief/email", response_model=BriefEmailOut)
def set_brief_email(
    body: BriefEmailIn, request: Request, session: Session = SessionDep, user: User = Depends(require_user)
) -> dict:
    """Goes to the account's own address only, so there is no recipient to verify."""
    if body.tz not in available_timezones():
        raise _error(422, "validation_error")
    user.brief_hour, user.brief_tz = body.hour, body.tz
    if body.hour is None:
        user.brief_emailed_at = None
    return _email_json(user, request.app.state.settings)


@router.post("/brief/seen", status_code=204)
def brief_seen(body: SeenIn, session: Session = SessionDep, user: User = Depends(require_user)) -> Response:
    """``until`` is the read brief's generated_at, so anything that arrived since stays unread."""
    until = min(body.until, datetime.now(UTC))
    if user.brief_seen_at is None or until > user.brief_seen_at:
        user.brief_seen_at = until
    return Response(status_code=204)
