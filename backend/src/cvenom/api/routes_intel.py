"""Threat-intel read API: indicator (IOC) lookup and threat actors."""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Annotated, Literal

from fastapi import APIRouter, Depends, Path, Query
from fastapi.responses import JSONResponse
from sqlalchemy.orm import Session

from cvenom.intel import actor_detail, search_actors, search_indicators
from cvenom.models import User

from .deps import (
    SessionDep,
    current_user,
    public_or_user,
    require_user,
    restricted_sources,
    source_list,
)
from .ratelimit import rate_limit
from .routes_read import _utf8_query
from .schemas_api import ActorDetail, ActorListOut, IndicatorListOut

# Same guards as the read router: the limiter must precede public_or_user.
router = APIRouter(
    prefix="/api",
    dependencies=[Depends(_utf8_query), Depends(rate_limit("read")), Depends(public_or_user)],
)

IndicatorTypeQ = Literal["ip", "cidr", "domain", "url", "md5", "sha1", "sha256"]


@router.get("/indicators", response_model=IndicatorListOut)
def indicators(
    q: Annotated[str | None, Query(max_length=2048)] = None,
    type_: Annotated[IndicatorTypeQ | None, Query(alias="type")] = None,
    source: Annotated[str | None, Query(max_length=400)] = None,  # comma list
    page: Annotated[int, Query(ge=1, le=1000)] = 1,
    page_size: Annotated[int, Query(ge=1, le=100)] = 50,
    session: Session = SessionDep,
    _user: User = Depends(require_user),  # raw indicators are for signed-in users only
) -> dict:
    return search_indicators(
        session, q=q, type_=type_, sources=source_list(source), page=page, page_size=page_size
    )


@router.get("/actors", response_model=ActorListOut)
def actors(
    q: Annotated[str | None, Query(max_length=200)] = None,
    active: bool = True,
    page: Annotated[int, Query(ge=1, le=1000)] = 1,
    page_size: Annotated[int, Query(ge=1, le=100)] = 50,
    session: Session = SessionDep,
    user: User | None = Depends(current_user),  # gated by the router-level public_or_user
) -> dict:
    return search_actors(
        session, datetime.now(UTC), q=q, active=active, page=page, page_size=page_size,
        hidden=restricted_sources(user),
    )


@router.get("/actors/{actor_id}", response_model=ActorDetail)
def actor(
    actor_id: Annotated[str, Path(max_length=36)],
    session: Session = SessionDep,
    user: User | None = Depends(current_user),
):
    found = actor_detail(session, datetime.now(UTC), actor_id, restricted_sources(user))
    if found is None:
        return JSONResponse({"error": "not_found"}, status_code=404)
    return found
