"""The software a signed-in user runs, private to them; its CVEs are GET /api/cves?software=."""

from __future__ import annotations

from collections import Counter

from fastapi import APIRouter, Depends, HTTPException, Response
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import delete, func, select
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.orm import Session

from cvenom.models import Cve, SoftwareItem, User
from cvenom.software import software_items, software_matches
from cvenom.vendors import ecosystem_key, product_key

from .deps import SessionDep, public_or_user, require_user
from .ratelimit import rate_limit
from .routes_read import _utf8_query
from .schemas_api import SoftwareAdded, SoftwareOut

MAX_SOFTWARE = 1000
MAX_ID = 2**31 - 1

router = APIRouter(
    prefix="/api/software",
    dependencies=[Depends(_utf8_query), Depends(rate_limit("read")), Depends(public_or_user)],
)


class SoftwareIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    vendor: str = Field(max_length=128)
    product: str = Field(max_length=128)
    version: str = Field(default="", max_length=64)


class SoftwareBatch(BaseModel):
    model_config = ConfigDict(extra="forbid")
    items: list[SoftwareIn] = Field(min_length=1, max_length=200)


@router.get("", response_model=list[SoftwareOut])
def list_software(session: Session = SessionDep, user: User = Depends(require_user)) -> list[dict]:
    items = software_items(session, user)
    affected, maybe, exploited = Counter(), Counter(), Counter()
    for matches in software_matches(session, items).values():
        for m in matches:
            (affected if m.confirmed else maybe)[m.item.id] += 1
            exploited[m.item.id] += m.exploited
    keys = {f"{i.vendor}:{i.product}" for i in items}
    names = select(func.unnest(Cve.vendor_keys).label("k")).where(Cve.vendor_keys.overlap(sorted(keys))).subquery()
    known = set(session.scalars(select(names.c.k).where(names.c.k.in_(keys)).distinct())) if keys else set()
    return [
        {
            "id": i.id, "label": i.label, "version": i.version, "affected": affected[i.id],
            "unconfirmed": maybe[i.id], "exploited": exploited[i.id], "known": f"{i.vendor}:{i.product}" in known,
        }
        for i in items
    ]


@router.post("", response_model=SoftwareAdded)
def add_software(body: SoftwareBatch, session: Session = SessionDep, user: User = Depends(require_user)) -> dict:
    """Adds what is new. A product no CVE names yet is kept (one may come) and listed with known=false."""
    rows: dict[tuple, dict] = {}
    for i in body.items:
        vendor, product, version = ecosystem_key(i.vendor), product_key(i.product), i.version.strip()
        if vendor and product and "\x00" not in f"{i.vendor}{i.product}{version}":
            label = f"{i.vendor.strip()} {i.product.strip()}"
            rows[vendor, product, version] = {
                "user_id": user.id, "vendor": vendor, "product": product, "version": version, "label": label,
            }
    if not rows:
        raise HTTPException(status_code=422, detail={"error": "validation_error"})
    # Lock the user row so parallel adds cannot both pass the limit.
    session.execute(select(User.id).where(User.id == user.id).with_for_update())
    have = {(i.vendor, i.product, i.version) for i in software_items(session, user)}
    new = [r for k, r in rows.items() if k not in have]
    if len(have) + len(new) > MAX_SOFTWARE:
        raise HTTPException(status_code=409, detail={"error": "software_full"})
    if new:
        session.execute(insert(SoftwareItem).values(new))
    return {"added": len(new), "skipped": len(body.items) - len(new)}


@router.delete("/{item_id}", status_code=204)
def remove_software(item_id: int, session: Session = SessionDep, user: User = Depends(require_user)) -> Response:
    done = 0 < item_id <= MAX_ID and session.execute(
        delete(SoftwareItem).where(SoftwareItem.id == item_id, SoftwareItem.user_id == user.id)).rowcount
    if not done:
        raise HTTPException(status_code=404, detail={"error": "not_found"})
    return Response(status_code=204)


@router.delete("", status_code=204)
def clear_software(session: Session = SessionDep, user: User = Depends(require_user)) -> Response:
    session.execute(delete(SoftwareItem).where(SoftwareItem.user_id == user.id))
    return Response(status_code=204)
