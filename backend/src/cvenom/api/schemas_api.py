"""Explicit response models for the public read API (field allowlists)."""

from __future__ import annotations

from datetime import UTC, date, datetime
from typing import Annotated, Literal

from pydantic import BaseModel, PlainSerializer

from cvenom.schemas import Ssvc, VersionSource


def _to_utc(v: datetime) -> datetime:
    return v.replace(tzinfo=UTC) if v.tzinfo is None else v.astimezone(UTC)


UtcDatetime = Annotated[datetime, PlainSerializer(_to_utc, return_type=datetime)]


class CveItem(BaseModel):
    cve_id: str
    cvss: float | None
    epss_percentile: float | None
    kev: bool
    kev_added: date | None
    kev_source: str | None
    poc_badge: bool
    patch_available: bool | None
    published: UtcDatetime | None
    summary: str
    recent_story_count: int
    product: str | None
    last_seen: UtcDatetime | None


class LaneOut(BaseModel):
    total: int
    items: list[CveItem]


class LanesOut(BaseModel):
    EXPLOITED: LaneOut
    LIKELY: LaneOut
    LOUD: LaneOut
    FRESH: LaneOut


class CveListOut(BaseModel):
    items: list[CveItem]
    page: int
    page_size: int
    total: int
    # q was an exact CVE id (all other filters ignored); filtered_out = it exists but the
    # other filters would have hidden it.
    exact_match: bool = False
    exact_match_filtered_out: bool = False


class StoryRef(BaseModel):
    title: str
    url: str
    source: str
    published: UtcDatetime


class GeoEventOut(BaseModel):
    kind: str
    country_code: str | None
    label: str | None
    magnitude: float
    observed_at: UtcDatetime
    details: dict


class CveReferenceOut(BaseModel):
    url: str
    tags: list[str]


class PocOut(BaseModel):
    url: str
    source: str


class CveEventOut(BaseModel):
    kind: str
    occurred_at: UtcDatetime
    source: str
    detail: dict


class AffectedVersionOut(BaseModel):
    product: str
    vendor: str | None = None
    ecosystem: str | None = None
    introduced: str | None = None
    fixed: str | None = None
    last_affected: str | None = None
    source: VersionSource


class RelatedCve(BaseModel):
    cve_id: str
    cvss: float | None
    kev: bool
    epss_percentile: float | None
    product: str | None


class GeoTop(BaseModel):
    country_code: str
    events: int


class EpssPointOut(BaseModel):
    day: date
    score: float


class CveDetail(CveItem):
    epss: float | None
    affected: list
    kev_name: str | None
    kev_action: str | None
    kev_due: date | None
    kev_ransomware: bool | None
    kev_notes: str | None
    cvss_vector: str | None
    cvss_severity: str | None
    ssvc: Ssvc | None
    nuclei_url: str | None
    epss_history: list[EpssPointOut]
    epss_model_changes: list[date]
    cwes: list[str]
    references: list[CveReferenceOut]
    pocs: list[PocOut]
    last_modified: UtcDatetime | None
    stories: list[StoryRef]
    geo_events: list[GeoEventOut]
    events: list[CveEventOut]
    affected_versions: list[AffectedVersionOut]
    related: list[RelatedCve]
    geo_top: list[GeoTop]
    updated_at: UtcDatetime
    actors: list["ActorRef"] = []


class VelocityPoint(BaseModel):
    day: date
    count: int


class VelocityOut(BaseModel):
    series: list[VelocityPoint]
    current: int
    rising: bool


class SummaryOut(BaseModel):
    range: str
    new_kev: int
    new_kev_cisa: int
    kev_due_soon: int
    new_critical: int
    public_exploits: int
    latest_kev_added: date | None


class VolumeBucket(BaseModel):
    start: UtcDatetime
    crit: int
    high: int
    med: int
    low: int
    unscored: int  # published in this bucket, no CVSS yet


class VolumeOut(BaseModel):
    range: str
    unit: Literal["hour", "day"]
    buckets: list[VolumeBucket]
    total: int  # scored CVEs only; all CVEs = total + unscored
    unscored: int


class GeoSummaryItem(BaseModel):
    country_code: str
    kind: str
    magnitude: float
    events: int
    last_seen: UtcDatetime


class CountryCount(BaseModel):
    kind: str
    events: int
    magnitude: float


class CountrySource(BaseModel):
    source: str
    events: int


class CountryTrendPoint(BaseModel):
    bucket: UtcDatetime
    events: int


class CountryTopCve(BaseModel):
    cve_id: str
    cvss: float | None
    events: int


class CountryEventOut(BaseModel):
    source: str
    kind: str
    label: str | None
    magnitude: float
    observed_at: UtcDatetime
    asn: int | None
    story_url: str | None
    details: dict


class CountryActivityOut(BaseModel):
    country_code: str
    window_hours: int
    counts: list[CountryCount]
    top_sources: list[CountrySource]
    trend: list[CountryTrendPoint]
    trend_unit: Literal["hour", "day"]
    top_cves: list[CountryTopCve]
    events: list[CountryEventOut] | None


class StoryItem(BaseModel):
    title: str
    summary: str
    url: str
    source: str
    published: UtcDatetime
    cve_ids: list[str]


LoudStory = StoryItem


class StoryListOut(BaseModel):
    items: list[StoryItem]
    page: int
    page_size: int
    total: int
    sources: dict[str, int] = {}  # story count per source for this kind, for the source picker


class StoryDetailOut(StoryItem):
    details: dict


class IndicatorOut(BaseModel):
    type: str
    value: str
    source: str
    malware: str | None
    threat: str | None
    tags: list[str]
    confidence: int | None
    reference: str | None
    first_seen: UtcDatetime
    last_seen: UtcDatetime


class IndicatorListOut(BaseModel):
    items: list[IndicatorOut]
    page: int
    page_size: int
    total: int
    # How the query was read: ip, cidr, domain, url, hash, text (malware/tag), or none.
    query_kind: str
    sources: dict[str, int]  # indicator count per source (whole store), for the page header


class ActorRef(BaseModel):
    id: str
    name: str
    country: str | None


class ActorItem(ActorRef):
    aliases: list[str]
    mitre_id: str | None
    story_count: int  # stories naming the actor in the last 90 days
    last_seen: UtcDatetime | None


class ActorListOut(BaseModel):
    items: list[ActorItem]
    page: int
    page_size: int
    total: int


class ActorCve(BaseModel):
    cve_id: str
    cvss: float | None
    kev: bool
    epss_percentile: float | None
    stories: int


class ActorDetail(ActorItem):
    description: str
    refs: list[str]
    stories: list[StoryRef]
    cves: list[ActorCve]


CveDetail.model_rebuild()


class VendorOut(BaseModel):
    vendor: str
    label: str
    cves: int


class WatchItemOut(BaseModel):
    id: int
    vendor: str
    product: str
    label: str
    # Last 30 days, except `due` (KEV deadline within 7 days).
    exploited: int
    exploits: int
    new: int
    due: int


class FollowedCveOut(BaseModel):
    cve_id: str
    product: str | None
    summary: str
    cvss: float | None
    kev: bool
    kev_due: date | None
    poc_badge: bool
    patch_available: bool | None


class BriefReason(BaseModel):
    kind: Literal["kev_added", "poc_published", "epss_crossed", "scored", "patched"]
    source: str
    at: UtcDatetime


class BriefItem(CveItem):
    kev_due: date | None
    reasons: list[BriefReason]
    follows: list[str]
    runs: list[str]  # the user's own software it affects


class BriefSection(BaseModel):
    total: int
    items: list[BriefItem]


class BriefStory(BaseModel):
    title: str
    summary: str
    url: str
    source: str
    published: UtcDatetime
    cve_ids: list[str]
    coverage: int


class BriefOut(BaseModel):
    since: UtcDatetime
    generated_at: UtcDatetime
    watching: int
    followed: BriefSection
    vendors: BriefSection
    exploited: BriefSection
    exploits: BriefSection
    due: BriefSection
    stories: list[BriefStory]
    breaches: list[StoryItem]


class BriefEmailOut(BaseModel):
    hour: int | None
    tz: str
    available: bool  # the server has SMTP set up


class VendorAlertsOut(BaseModel):
    enabled: bool
    available: bool  # the server has SMTP set up


class SoftwareOut(BaseModel):
    id: int
    label: str
    version: str
    affected: int
    unconfirmed: int  # the CVE names the product, but no source says which versions
    exploited: int
    known: bool  # some recorded CVE names this product; false usually means a misspelt name


class SoftwareAdded(BaseModel):
    added: int
    skipped: int


class CoverageEvent(BaseModel):
    cve_id: str
    kind: Literal["published", "poc_published", "kev_added"]
    at: UtcDatetime


class CoverageOut(BaseModel):
    story: StoryDetailOut
    articles: list[StoryItem]
    cves: list[RelatedCve]
    events: list[CoverageEvent]
