import html
import re
import unicodedata
from datetime import date, datetime, timedelta, timezone
from typing import Literal
from urllib.parse import unquote, urlsplit

from pydantic import BaseModel, Field, ValidationError, field_validator

# ASCII digits only (no Unicode digits), anchored on the whole string via fullmatch.
CVE_ID_RE = re.compile(r"CVE-\d{4}-\d{4,7}", re.ASCII)
COUNTRY_RE = re.compile(r"[A-Z]{2}", re.ASCII)
# Backslash too: urlsplit keeps it in the host, but a browser reads it as "/" (http://x.onion\y/).
_BAD_URL_CHARS = re.compile(r"[\s\x00-\x1f\x7f\\]")
_CONTROL_CHARS = re.compile(r"[\x00-\x1f\x7f]")
MIN_YEAR, MAX_YEAR = 1970, 2100
MAX_FUTURE_SKEW = timedelta(hours=1)


def bound_datetime(value: datetime) -> datetime:
    """Aware UTC; reject years outside 1970..2100; clamp >1h-future values to now."""
    if value.tzinfo is None:
        value = value.replace(tzinfo=timezone.utc)
    try:
        value = value.astimezone(timezone.utc)
    except (OverflowError, OSError) as exc:
        raise ValueError("datetime out of range") from exc
    if not MIN_YEAR <= value.year <= MAX_YEAR:
        raise ValueError(f"datetime year {value.year} outside {MIN_YEAR}..{MAX_YEAR}")
    now = datetime.now(timezone.utc)
    return now if value - now > MAX_FUTURE_SKEW else value


def validate_cve_id(value: object) -> str:
    if not isinstance(value, str):
        raise ValueError("cve_id must be a string")
    normalized = value.strip().upper()
    if not CVE_ID_RE.fullmatch(normalized):
        raise ValueError(f"invalid cve_id {value!r}")
    return normalized


# IDNA label separators that WHATWG URL parsing maps to "." (ideographic, fullwidth, halfwidth).
_IDNA_DOTS = str.maketrans({"\u3002": ".", "\uff0e": ".", "\uff61": "."})


_NORMALISE_MAX_ROUNDS = 10
MAX_URL_LEN = 2048
_URL_MARKUP_CHARS = frozenset('<>"`')
# Default-ignorable code points a browser/renderer drops: Cf (soft hyphen, ZWSP, ...), CGJ,
# Mongolian free variation selectors and variation selectors.
_IGNORABLE_EXTRA = frozenset([0x034F, *range(0x180B, 0x1810), *range(0xFE00, 0xFE10)])


def _strip_ignorables(text: str) -> str:
    return "".join(
        ch for ch in text if ord(ch) not in _IGNORABLE_EXTRA and unicodedata.category(ch) != "Cf"
    )


def normalize_onion_text(value: str) -> str:
    """Normalise text the way a browser (and our ingest sanitiser) would read it.

    Repeats until stable (bounded): HTML-entity decode (ingest's sanitize_text decodes
    entities to a fixed point, so `&#46;` becomes `.`), percent-decode, NFKC (fullwidth
    letters/dots), map the IDNA dot separators to "."; then lower-case.
    """
    text = value
    for _ in range(_NORMALISE_MAX_ROUNDS):
        prev = text
        text = _strip_ignorables(unicodedata.normalize("NFKC", unquote(html.unescape(text))))
        text = text.translate(_IDNA_DOTS)
        if text == prev:
            break
    return text.lower()


def contains_onion(text: str) -> bool:
    """True if `text`, once normalised, mentions a `.onion` name anywhere."""
    return ".onion" in normalize_onion_text(text)


def _is_onion_host(hostname: str) -> bool:
    """True if the host is (or ends in) .onion as a browser would see it.

    Normalises like WHATWG host parsing does before the check (see normalize_onion_text),
    then drops trailing dots.
    """
    host = normalize_onion_text(hostname).rstrip(".")
    return host == "onion" or host.endswith(".onion")


def _check_http_url(url: str) -> None:
    if not url or _BAD_URL_CHARS.search(url):
        raise ValueError("url is empty or contains whitespace/control characters or a backslash")
    if _URL_MARKUP_CHARS.intersection(url):
        raise ValueError("url contains markup characters")
    try:
        parts = urlsplit(url)
    except ValueError as exc:
        raise ValueError(f"invalid url: {exc}") from exc
    if parts.scheme.lower() not in ("http", "https") or not parts.netloc:
        raise ValueError("url must be http(s) with a host")
    if parts.username or parts.password:
        raise ValueError("url must not contain userinfo")
    if _is_onion_host(parts.hostname or ""):
        raise ValueError("onion urls are not allowed")


def _entity_decoded(url: str) -> str:
    """The URL as ingest stores it and the frontend reads it: HTML entities decoded to a fixed point."""
    text = url
    for _ in range(_NORMALISE_MAX_ROUNDS):
        decoded = html.unescape(text)
        if decoded == text:
            return text
        text = decoded
    raise ValueError("url entity encoding does not settle")


def validate_http_url(value: object) -> str:
    """Accept an http(s) URL with a host, no userinfo and no .onion host; return it unchanged (stripped).

    The checks run on the raw string and again on its entity-decoded form: on the raw string
    `http://x.onion&#46;/` has the host `x.onion&` (`#` starts the fragment), but sanitize_text
    decodes it to `http://x.onion./` before it is stored. Only the host is checked for .onion, so
    `https://example.com/x.onion` and `https://onion.example.com/` still pass.
    """
    if not isinstance(value, str):
        raise ValueError("url must be a string")
    if len(value) > MAX_URL_LEN:  # before any normalisation: NFKC is super-linear
        raise ValueError("url is too long")
    url = value.strip()
    _check_http_url(url)
    decoded = _entity_decoded(url)
    if decoded != url:
        _check_http_url(decoded)
    return url


CWE_RE = re.compile(r"CWE-\d{1,6}", re.ASCII)
CvssSeverity = Literal["NONE", "LOW", "MEDIUM", "HIGH", "CRITICAL"]
_SEVERITIES = frozenset(("NONE", "LOW", "MEDIUM", "HIGH", "CRITICAL"))
MAX_REFERENCES = 20
MAX_CWES = 20
MAX_REF_TAGS = 10
MAX_REF_TAG_LEN = 64
MAX_CVSS_VECTOR_LEN = 255
MAX_AFFECTED_VERSIONS = 50
MAX_AFFECTED_FIELD_LEN = 128
MAX_POCS_PER_SOURCE = 10
MAX_POCS = 40  # bound on the stored list across all sources
MAX_POC_SOURCE_LEN = 64


class CveReference(BaseModel):
    url: str
    tags: list[str] = Field(default_factory=list)

    @field_validator("url", mode="before")
    @classmethod
    def _validate_url(cls, value: object) -> str:
        return validate_http_url(value)

    @field_validator("tags", mode="before")
    @classmethod
    def _bound_tags(cls, value: object) -> list[str]:
        """Keep only str tags of <= 64 chars, at most 10; never fails the reference."""
        if not isinstance(value, (list, tuple)):
            return []
        return [t for t in value if isinstance(t, str) and len(t) <= MAX_REF_TAG_LEN][:MAX_REF_TAGS]


class PocLink(BaseModel):
    url: str
    source: str = Field(min_length=1, max_length=MAX_POC_SOURCE_LEN)

    @field_validator("url", mode="before")
    @classmethod
    def _validate_url(cls, value: object) -> str:
        return validate_http_url(value)


# CNA: what the CVE's publisher reported, used until (or unless) NVD adds its own product list.
VersionSource = Literal["OSV", "NVD", "CNA", "GHSA", "Fortinet", "Palo Alto Networks"]


class AffectedVersion(BaseModel):
    product: str = Field(min_length=1, max_length=MAX_AFFECTED_FIELD_LEN)
    vendor: str | None = Field(default=None, max_length=MAX_AFFECTED_FIELD_LEN)
    ecosystem: str | None = Field(default=None, max_length=MAX_AFFECTED_FIELD_LEN)
    introduced: str | None = Field(default=None, max_length=MAX_AFFECTED_FIELD_LEN)
    fixed: str | None = Field(default=None, max_length=MAX_AFFECTED_FIELD_LEN)
    last_affected: str | None = Field(default=None, max_length=MAX_AFFECTED_FIELD_LEN)
    source: VersionSource


class Ssvc(BaseModel):
    """CISA's SSVC assessment of a CVE."""

    exploitation: Literal["none", "poc", "active"]
    automatable: Literal["yes", "no"]
    technical_impact: Literal["partial", "total"]


class NormalizedCve(BaseModel):
    cve_id: str

    @field_validator("cve_id", mode="before")
    @classmethod
    def _validate_cve_id(cls, value: object) -> str:
        return validate_cve_id(value)

    published: datetime | None = None
    cvss: float | None = Field(default=None, ge=0, le=10, allow_inf_nan=False)
    epss: float | None = Field(default=None, ge=0, le=1, allow_inf_nan=False)
    epss_percentile: float | None = Field(default=None, ge=0, le=1, allow_inf_nan=False)
    kev: bool = False
    kev_added: date | None = None
    kev_source: str | None = None
    poc_badge: bool = False
    patch_available: bool | None = None
    affected: list[str] = Field(default_factory=list)
    # Vendor keys the source states outright (KEV); the rest are derived on upsert (cvenom.vendors).
    vendor_keys: list[str] = Field(default_factory=list)
    summary: str | None = None
    # KEV catalog detail (CISA / VulnCheck) and NVD detail. None = "not provided":
    # upsert_cve leaves the stored value alone, so a KEV record never wipes NVD lists.
    kev_name: str | None = None
    kev_action: str | None = None
    kev_due: date | None = None
    kev_ransomware: bool | None = None
    kev_notes: str | None = None
    cvss_vector: str | None = None
    cvss_severity: CvssSeverity | None = None
    cwes: list[str] | None = None
    references: list[CveReference] | None = None
    last_modified: datetime | None = None
    affected_versions: list[AffectedVersion] | None = None
    # Public PoC/exploit links. None = "not provided"; a list replaces only its own sources' links.
    pocs: list[PocLink] | None = None
    ssvc: Ssvc | None = None
    nuclei_url: str | None = None

    @field_validator("cvss_vector", mode="before")
    @classmethod
    def _bound_vector(cls, value: object) -> str | None:
        # A non-string or overlong vector (column is String(255)) is dropped, never fails the record.
        if not isinstance(value, str) or len(value) > MAX_CVSS_VECTOR_LEN:
            return None
        return value

    @field_validator("cvss_severity", mode="before")
    @classmethod
    def _known_severity(cls, value: object) -> str | None:
        if isinstance(value, str) and value.strip().upper() in _SEVERITIES:
            return value.strip().upper()
        return None  # unknown severity never fails the record

    @field_validator("cwes", mode="before")
    @classmethod
    def _filter_cwes(cls, value: object) -> list[str] | None:
        """Keep ``CWE-<1..6 digits>`` only (drops NVD-CWE-Other etc.), deduped in order, max 20."""
        if not isinstance(value, (list, tuple)):
            return None
        kept = [c for c in value if isinstance(c, str) and CWE_RE.fullmatch(c)]
        return list(dict.fromkeys(kept))[:MAX_CWES]

    @field_validator("references", mode="before")
    @classmethod
    def _filter_references(cls, value: object) -> list[CveReference] | None:
        """Drop invalid entries (bad/onion/non-http url, bad shape), cap at 20; never fails."""
        if not isinstance(value, (list, tuple)):
            return None
        kept: list[CveReference] = []
        for item in value:
            if len(kept) >= MAX_REFERENCES:
                break
            try:
                kept.append(CveReference.model_validate(item))
            except ValidationError:
                continue
        return kept

    @field_validator("affected_versions", mode="before")
    @classmethod
    def _filter_affected_versions(cls, value: object) -> list[AffectedVersion] | None:
        """Drop invalid entries, cap at 50; never fails the record."""
        if not isinstance(value, (list, tuple)):
            return None
        kept: list[AffectedVersion] = []
        for item in value:
            if len(kept) >= MAX_AFFECTED_VERSIONS:
                break
            try:
                kept.append(AffectedVersion.model_validate(item))
            except ValidationError:
                continue
        return kept

    @field_validator("pocs", mode="before")
    @classmethod
    def _filter_pocs(cls, value: object) -> list[PocLink] | None:
        """Drop invalid entries, keep at most 10 per source; never fails the record."""
        if not isinstance(value, (list, tuple)):
            return None
        kept: list[PocLink] = []
        per_source: dict[str, int] = {}
        for item in value:
            try:
                poc = PocLink.model_validate(item)
            except ValidationError:
                continue
            if per_source.get(poc.source, 0) < MAX_POCS_PER_SOURCE:
                per_source[poc.source] = per_source.get(poc.source, 0) + 1
                kept.append(poc)
        return kept

    @field_validator("last_modified")
    @classmethod
    def _bound_last_modified(cls, value: datetime | None) -> datetime | None:
        return None if value is None else bound_datetime(value)

    @field_validator("published")
    @classmethod
    def _bound_published(cls, value: datetime | None) -> datetime | None:
        # An out-of-range upstream date (e.g. a Go zero time) becomes "unknown", never a failure.
        if value is None:
            return None
        try:
            return bound_datetime(value)
        except ValueError:
            return None

    @field_validator("kev_added")
    @classmethod
    def _bound_kev_added(cls, value: date | None) -> date | None:
        if value is None or MIN_YEAR <= value.year <= MAX_YEAR:
            return value
        return None


class NormalizedStory(BaseModel):
    url: str
    source: str
    title: str
    summary: str
    published: datetime
    details: dict = Field(default_factory=dict)  # stored raw; the pipeline sanitizes
    # CVEs the source names in structured data (advisories); unioned with ids found in the text.
    cve_ids: list[str] = Field(default_factory=list)

    @field_validator("url", mode="before")
    @classmethod
    def _validate_url(cls, value: object) -> str:
        return validate_http_url(value)

    @field_validator("published")
    @classmethod
    def _bound_published(cls, value: datetime) -> datetime:
        return bound_datetime(value)

    @field_validator("cve_ids", mode="before")
    @classmethod
    def _valid_cve_ids(cls, value: object) -> list[str]:
        """Keep valid CVE ids only (deduped, max 500); never fails the story."""
        if not isinstance(value, (list, tuple)):
            return []
        kept = []
        for v in value:
            try:
                kept.append(validate_cve_id(v))
            except ValueError:
                continue
        return list(dict.fromkeys(kept))[:500]


# Story sources that are vendor/government advisories, not news: they link to CVEs and show in
# the CVE drawer and the Advisories list, but never count toward Loud or news volume.
ADVISORY_SOURCES = frozenset({
    "GitHub Advisories", "CISA ICS", "Cisco PSIRT", "Fortinet PSIRT", "Palo Alto Networks PSIRT",
})
# Breach records: a list of their own, matched to followed vendors by name; not news either.
BREACH_SOURCES = frozenset({"Have I Been Pwned"})
NOT_NEWS = ADVISORY_SOURCES | BREACH_SOURCES


# fix_released is deliberately absent: no source gives it a date (ruling R13).
CVE_EVENT_KINDS = (
    "reserved", "published", "nvd_modified", "poc_published", "detection",
    "first_news", "kev_added", "epss_crossed",
)


class NormalizedCveEvent(BaseModel):
    cve_id: str
    kind: Literal[
        "reserved", "published", "nvd_modified", "poc_published", "detection",
        "first_news", "kev_added", "epss_crossed",
    ]
    occurred_at: datetime
    source: str = Field(min_length=1, max_length=64)
    detail: dict = Field(default_factory=dict)  # stored raw; insert_cve_events sanitizes

    @field_validator("cve_id", mode="before")
    @classmethod
    def _validate_cve_id(cls, value: object) -> str:
        return validate_cve_id(value)

    @field_validator("occurred_at")
    @classmethod
    def _bound_occurred_at(cls, value: datetime) -> datetime:
        return bound_datetime(value)

    @field_validator("source")
    @classmethod
    def _validate_source(cls, value: str) -> str:
        if _CONTROL_CHARS.search(value):
            raise ValueError("source contains control characters")
        return value


class NormalizedGeoEvent(BaseModel):
    source: str
    external_id: str = Field(min_length=1, max_length=256)
    kind: Literal["scan", "outage", "victim", "c2", "bgp"]
    country_code: str | None = None
    asn: int | None = Field(default=None, ge=0, le=4294967295)
    observed_at: datetime
    magnitude: float = Field(default=1.0, ge=0, allow_inf_nan=False)
    label: str | None = None  # stored raw; the pipeline sanitizes
    cve_id: str | None = None
    story_url: str | None = None
    details: dict = Field(default_factory=dict)

    @field_validator("external_id")
    @classmethod
    def _validate_external_id(cls, value: str) -> str:
        if not value.strip() or _CONTROL_CHARS.search(value):
            raise ValueError("external_id is blank or contains control characters")
        return value

    @field_validator("country_code", mode="before")
    @classmethod
    def _validate_country(cls, value: object) -> str | None:
        if value is None:
            return None
        if not isinstance(value, str):
            raise ValueError("country_code must be a string")
        code = value.upper()
        if not COUNTRY_RE.fullmatch(code):
            raise ValueError(f"invalid country_code {value!r}")
        return code

    @field_validator("cve_id", mode="before")
    @classmethod
    def _validate_cve(cls, value: object) -> str | None:
        return None if value is None else validate_cve_id(value)

    @field_validator("story_url", mode="before")
    @classmethod
    def _validate_story_url(cls, value: object) -> str | None:
        return None if value is None else validate_http_url(value)

    @field_validator("observed_at")
    @classmethod
    def _to_utc(cls, value: datetime) -> datetime:
        return bound_datetime(value)


# --- Indicators (IOCs) ----------------------------------------------------

IndicatorType = Literal["ip", "cidr", "domain", "url", "md5", "sha1", "sha256"]
_HASH_LEN = {"md5": 32, "sha1": 40, "sha256": 64}
_HEX_RE = re.compile(r"[0-9a-f]+", re.ASCII)
# One LDH label; checked per label (never one regex over the whole name: nested quantifiers
# over dot-separated input backtrack polynomially).
_LABEL_RE = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", re.ASCII)
_TLD_RE = re.compile(r"[a-z]{2,63}|xn--[a-z0-9-]{1,59}", re.ASCII)


def is_domain(name: str) -> bool:
    """Lower-case LDH domain: 4..253 chars, at least two labels, alphabetic (or punycode) TLD."""
    if not 4 <= len(name) <= 253:
        return False
    *labels, tld = name.split(".")
    return bool(labels) and _TLD_RE.fullmatch(tld) is not None and all(
        _LABEL_RE.fullmatch(label) for label in labels
    )
MAX_INDICATOR_TAGS = 10
MAX_TAG_LEN = 64
MAX_LABEL_LEN = 128


def _bounded_str(value: object, limit: int) -> str | None:
    if not isinstance(value, str):
        return None
    clean = value.strip()
    return clean[:limit] if clean and not _CONTROL_CHARS.search(clean) else None


def normalize_indicator_value(kind: str, value: object) -> tuple[str, str | None]:
    """Canonical (value, host) for an indicator; ValueError if it is not a valid ``kind``.

    ip/cidr: ipaddress text (a cidr keeps its network address); domain: lower-case,
    no trailing dot; url: validate_http_url, host lower-cased; hashes: lower-case hex.
    """
    import ipaddress

    if not isinstance(value, str):
        raise ValueError("indicator value must be a string")
    text = value.strip()
    if kind == "ip":
        ip = ipaddress.ip_address(text.strip("[]"))
        if not ip.is_global:  # private/reserved addresses in a feed are noise
            raise ValueError("ip is not globally routable")
        return str(ip), str(ip)
    if kind == "cidr":
        net = ipaddress.ip_network(text, strict=False)
        if net.prefixlen < 8 or not net.is_global:  # never let a bad row match most IPs
            raise ValueError("cidr is too broad or not global")
        return str(net), None
    if kind == "domain":
        host = text.lower().rstrip(".")
        if not is_domain(host) or _is_onion_host(host):
            raise ValueError("invalid domain")
        return host, host
    if kind == "url":
        url = validate_http_url(text)
        return url, (urlsplit(url).hostname or "").lower() or None
    if kind in _HASH_LEN:
        digest = text.lower()
        if len(digest) != _HASH_LEN[kind] or not _HEX_RE.fullmatch(digest):
            raise ValueError(f"invalid {kind}")
        return digest, None
    raise ValueError(f"unknown indicator type {kind!r}")


class NormalizedIndicator(BaseModel):
    source: str = Field(min_length=1, max_length=32)
    type: IndicatorType
    value: str
    host: str | None = None  # derived from value; never taken from input
    malware: str | None = None
    threat: str | None = None
    tags: list[str] = Field(default_factory=list)
    confidence: int | None = Field(default=None, ge=0, le=100)
    reference: str | None = None
    first_seen: datetime
    last_seen: datetime

    @field_validator("value")
    @classmethod
    def _canonical(cls, value: str, info) -> str:
        kind = info.data.get("type")
        if kind is None:
            raise ValueError("type is required before value")
        return normalize_indicator_value(kind, value)[0]

    def model_post_init(self, _ctx) -> None:
        self.host = normalize_indicator_value(self.type, self.value)[1]

    @field_validator("malware", mode="before")
    @classmethod
    def _malware(cls, value: object) -> str | None:
        return _bounded_str(value, MAX_LABEL_LEN)

    @field_validator("threat", mode="before")
    @classmethod
    def _threat(cls, value: object) -> str | None:
        return _bounded_str(value, 64)

    @field_validator("tags", mode="before")
    @classmethod
    def _tags(cls, value: object) -> list[str]:
        if not isinstance(value, (list, tuple)):
            return []
        kept = [t for v in value if (t := _bounded_str(v, MAX_TAG_LEN))]
        return list(dict.fromkeys(kept))[:MAX_INDICATOR_TAGS]

    @field_validator("confidence", mode="before")
    @classmethod
    def _confidence(cls, value: object) -> int | None:
        # Out-of-range or non-numeric confidence is dropped, never fails the record.
        if isinstance(value, bool) or not isinstance(value, (int, float)):
            return None
        return int(value) if 0 <= value <= 100 else None

    @field_validator("reference", mode="before")
    @classmethod
    def _reference(cls, value: object) -> str | None:
        try:
            return None if value is None else validate_http_url(value)
        except ValueError:
            return None

    @field_validator("first_seen", "last_seen")
    @classmethod
    def _bound_seen(cls, value: datetime) -> datetime:
        return bound_datetime(value)

    @field_validator("source")
    @classmethod
    def _validate_source(cls, value: str) -> str:
        if _CONTROL_CHARS.search(value):
            raise ValueError("source contains control characters")
        return value


# --- Threat actors ---------------------------------------------------------

MAX_ACTOR_ALIASES = 50
MAX_ACTOR_REFS = 10
MAX_ACTOR_DESCRIPTION = 4000
MITRE_GROUP_RE = re.compile(r"G\d{4}", re.ASCII)


class NormalizedActor(BaseModel):
    id: str  # MISP galaxy uuid
    name: str = Field(min_length=1, max_length=MAX_LABEL_LEN)
    aliases: list[str] = Field(default_factory=list)
    country: str | None = None
    description: str = ""
    mitre_id: str | None = None
    refs: list[str] = Field(default_factory=list)

    @field_validator("id", mode="before")
    @classmethod
    def _uuid(cls, value: object) -> str:
        import uuid

        return str(uuid.UUID(str(value)))

    @field_validator("name", mode="before")
    @classmethod
    def _name(cls, value: object) -> str:
        clean = _bounded_str(value, MAX_LABEL_LEN)
        if clean is None:
            raise ValueError("actor name is required")
        return clean

    @field_validator("aliases", mode="before")
    @classmethod
    def _aliases(cls, value: object) -> list[str]:
        if not isinstance(value, (list, tuple)):
            return []
        kept = [a for v in value if (a := _bounded_str(v, MAX_LABEL_LEN))]
        return list(dict.fromkeys(kept))[:MAX_ACTOR_ALIASES]

    @field_validator("country", mode="before")
    @classmethod
    def _country(cls, value: object) -> str | None:
        if isinstance(value, str) and COUNTRY_RE.fullmatch(value.strip().upper()):
            return value.strip().upper()
        return None

    @field_validator("description", mode="before")
    @classmethod
    def _description(cls, value: object) -> str:
        return value[:MAX_ACTOR_DESCRIPTION] if isinstance(value, str) else ""

    @field_validator("mitre_id", mode="before")
    @classmethod
    def _mitre(cls, value: object) -> str | None:
        return value if isinstance(value, str) and MITRE_GROUP_RE.fullmatch(value) else None

    @field_validator("refs", mode="before")
    @classmethod
    def _refs(cls, value: object) -> list[str]:
        if not isinstance(value, (list, tuple)):
            return []
        kept: list[str] = []
        for v in value:
            if len(kept) >= MAX_ACTOR_REFS:
                break
            try:
                kept.append(validate_http_url(v))
            except ValueError:
                continue
        return list(dict.fromkeys(kept))
