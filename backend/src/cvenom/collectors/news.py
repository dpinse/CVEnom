"""Security-news RSS/Atom collectors with conditional GET."""

from __future__ import annotations

import calendar
import hashlib
import io
import logging
import re
from datetime import UTC, datetime, timedelta

import feedparser
from pydantic import ValidationError

from cvenom.collectors.base import (
    Collector,
    CollectorResult,
    http_get_conditional,
    register,
)
from cvenom.extract import extract_cve_ids
from cvenom.schemas import NormalizedGeoEvent, NormalizedStory

log = logging.getLogger(__name__)

MAX_FEED_BYTES = 5_000_000
MAX_FUTURE_SKEW = timedelta(hours=1)

# Headlines that report an organisation being breached/hacked/extorted.
_BREACH = re.compile(
    r"\b(?:data breach|breach(?:ed|es)?|hacked|hack|cyberattack|cyber-attack|cyber attack"
    r"|ransomware attack|data leak|leaked data|data theft|stolen data|extortion)\b",
    re.IGNORECASE,
)
# shortcut: hand-written names/demonyms of commonly breached countries, matched case-sensitively in
# the headline only; widen the table (or add NER) if too many breach stories stay off the map.
_COUNTRY_NAMES: dict[str, tuple[str, ...]] = {
    "US": ("US", "U.S.", "USA", "United States", "American"),
    "GB": ("UK", "U.K.", "United Kingdom", "Britain", "British", "England", "English", "Scotland",
           "Scottish", "Wales", "Welsh"),
    "CA": ("Canada", "Canadian"), "AU": ("Australia", "Australian"),
    "NZ": ("New Zealand",), "IE": ("Ireland", "Irish"), "FR": ("France", "French"),
    "DE": ("Germany", "German"), "IT": ("Italy", "Italian"), "ES": ("Spain", "Spanish"),
    "PT": ("Portugal", "Portuguese"), "NL": ("Netherlands", "Dutch"),
    "BE": ("Belgium", "Belgian"), "CH": ("Switzerland", "Swiss"),
    "AT": ("Austria", "Austrian"), "SE": ("Sweden", "Swedish"), "NO": ("Norway", "Norwegian"),
    "DK": ("Denmark", "Danish"), "FI": ("Finland", "Finnish"), "PL": ("Poland", "Polish"),
    "CZ": ("Czech",), "RO": ("Romania", "Romanian"), "GR": ("Greece", "Greek"),
    "UA": ("Ukraine", "Ukrainian"), "RU": ("Russia", "Russian"), "TR": ("Turkey", "Turkish"),
    "IL": ("Israel", "Israeli"), "IR": ("Iran", "Iranian"), "SA": ("Saudi",),
    "AE": ("UAE", "Emirati"), "EG": ("Egypt", "Egyptian"),
    "ZA": ("South Africa", "South African"), "NG": ("Nigeria", "Nigerian"),
    "KE": ("Kenya", "Kenyan"), "IN": ("India", "Indian"), "PK": ("Pakistan", "Pakistani"),
    "CN": ("China", "Chinese"), "HK": ("Hong Kong",), "TW": ("Taiwan", "Taiwanese"),
    "JP": ("Japan", "Japanese"), "KR": ("South Korea", "South Korean"),
    "KP": ("North Korea", "North Korean"), "SG": ("Singapore", "Singaporean"),
    "MY": ("Malaysia", "Malaysian"), "ID": ("Indonesia", "Indonesian"),
    "TH": ("Thailand", "Thai"), "VN": ("Vietnam", "Vietnamese"),
    "PH": ("Philippines", "Philippine", "Filipino"), "MX": ("Mexico", "Mexican"),
    "BR": ("Brazil", "Brazilian"), "AR": ("Argentina", "Argentine", "Argentinian"),
    "CL": ("Chile", "Chilean"), "CO": ("Colombia", "Colombian"), "PE": ("Peru", "Peruvian"),
}
_NAME_TO_CC = {n: cc for cc, names in _COUNTRY_NAMES.items() for n in names}
# A demonym naming the attacker ("Chinese hackers", "Russia-linked group") is not the victim.
_COUNTRY = re.compile(
    r"(?<![\w.])(?<!New )("
    + "|".join(re.escape(n) for n in sorted(_NAME_TO_CC, key=len, reverse=True))
    + r")(?![\w])(?!'s? (?:hackers?|APT|spies|state)|\s*-?\s*(?:linked|backed|sponsored|aligned"
    r"|nexus|state|hackers?|APTs?|threat|spies|cyberspies|actors?|gangs?|groups?))"
)


_ROUNDUPS = ("In Other News", "Week in Review")  # multi-story digests name unrelated countries


def breach_country(title: str) -> str | None:
    """ISO-2 of the victim country of a breach headline, or None (not a breach, or 0 or 2+ countries)."""
    if not _BREACH.search(title) or title.startswith(_ROUNDUPS):
        return None
    codes = {_NAME_TO_CC[m] for m in _COUNTRY.findall(title)}
    return codes.pop() if len(codes) == 1 else None


class NewsFeedCollector(Collector):
    """Base for RSS/Atom news feeds. Subclasses set name, feed_url, source_name."""

    cadence_seconds = 900
    feed_url: str
    source_name: str
    extra_headers: dict[str, str] = {}

    def __init__(self, *args, **kwargs) -> None:
        super().__init__(*args, **kwargs)
        # Validators are committed to self.state only once the body is accepted.
        self._pending_validators: dict[str, str] = {}

    async def fetch(self) -> bytes | None:
        self._pending_validators = {}
        status, body, headers = await http_get_conditional(
            self.feed_url,
            etag=self.state.get("etag"),
            last_modified=self.state.get("last_modified"),
            headers=self.extra_headers,
            max_bytes=MAX_FEED_BYTES,
        )
        if status == 304:
            return None
        if headers.get("etag"):
            self._pending_validators["etag"] = headers["etag"]
        if headers.get("last-modified"):
            self._pending_validators["last_modified"] = headers["last-modified"]
        return body

    def _entries(self, raw: bytes | None) -> list | None:
        """Parsed feed entries, or None when the body is empty or refused (guard/bozo)."""
        if not raw:
            return None
        # Entity declarations enable billion-laughs / XXE; no legitimate news feed needs them.
        # Stripping NULs collapses UTF-16/UTF-32 (BOM or BOM-less, either endianness) ASCII-range
        # markup back to ASCII, so the marker is found without decoding. Encodings that do not
        # embed ASCII (e.g. EBCDIC) are not covered by this check.
        if b"<!entity" in raw.replace(b"\x00", b"").lower():
            log.warning("%s: feed contains <!ENTITY declarations; refusing to parse", self.name)
            return None
        # Wrap in a file object: given bytes/str, feedparser first tries to open() it as a local
        # path (and the entity guard above would have checked the path, not the file).
        parsed = feedparser.parse(io.BytesIO(raw))
        if parsed.get("bozo") and not parsed.get("entries"):
            log.warning(
                "%s: malformed feed with no entries: %s", self.name, parsed.get("bozo_exception")
            )
            return None
        return list(parsed.entries)

    def _cve_ids(self, entry) -> list[str]:
        """CVEs to link beyond those found in the title and summary."""
        return []

    def normalize(self, raw: bytes | None) -> CollectorResult:
        entries = self._entries(raw)
        if entries is None:
            return CollectorResult()

        now = datetime.now(UTC)
        stories: list[NormalizedStory] = []
        events: list[NormalizedGeoEvent] = []
        for entry in entries:
            try:
                link = entry.get("link")
                title = entry.get("title")
                if not link or not title:
                    log.warning("%s: skipping entry without link/title", self.name)
                    continue
                published = _entry_time(entry, now)
                if published - now > MAX_FUTURE_SKEW:
                    published = now
                story = NormalizedStory(
                    url=link,
                    source=self.source_name,
                    title=title,
                    # feedparser-sanitized HTML, not raw: a CVE id only inside a stripped
                    # attribute or script text is not extracted (accepted; ingest sanitizes again).
                    summary=entry.get("summary", "") or "",
                    published=published,
                    cve_ids=self._cve_ids(entry),
                )
                stories.append(story)
                if cc := breach_country(story.title):
                    events.append(
                        NormalizedGeoEvent(
                            source=self.source_name,
                            external_id=hashlib.sha256(story.url.encode()).hexdigest(),
                            kind="victim",
                            country_code=cc,
                            observed_at=published,
                            label=story.title,
                            story_url=story.url,
                            details={"breach": True},
                        )
                    )
            except (
                ValidationError, ValueError, TypeError, OverflowError, OSError, AttributeError, KeyError
            ) as exc:
                log.warning("%s: skipping bad entry: %s", self.name, exc)
        self.state.update(self._pending_validators)
        return CollectorResult(stories=stories, geo_events=events)


MIN_YEAR, MAX_YEAR = 1970, 2100


def _entry_time(entry, now: datetime) -> datetime:
    for key in ("published_parsed", "updated_parsed"):
        tm = entry.get(key)
        if tm:
            try:
                dt = datetime.fromtimestamp(calendar.timegm(tm), UTC)
            except (OverflowError, OSError, ValueError):
                return now
            if MIN_YEAR <= dt.year <= MAX_YEAR:
                return dt
            return now
    return now


@register
class KrebsCollector(NewsFeedCollector):
    name = "news_krebs"
    feed_url = "https://krebsonsecurity.com/feed/"
    source_name = "Krebs on Security"


@register
class HackerNewsCollector(NewsFeedCollector):
    name = "news_thn"
    feed_url = "https://feeds.feedburner.com/TheHackersNews"
    source_name = "The Hacker News"


@register
class BleepingComputerCollector(NewsFeedCollector):
    name = "news_bleeping"
    feed_url = "https://www.bleepingcomputer.com/feed/"
    source_name = "BleepingComputer"


@register
class SecurityWeekCollector(NewsFeedCollector):
    name = "news_securityweek"
    feed_url = "https://www.securityweek.com/feed/"
    source_name = "SecurityWeek"


@register
class TalosCollector(NewsFeedCollector):
    name = "news_talos"
    feed_url = "https://blog.talosintelligence.com/rss/"
    source_name = "Cisco Talos"


@register
class Unit42Collector(NewsFeedCollector):
    name = "news_unit42"
    feed_url = "https://unit42.paloaltonetworks.com/feed/"
    source_name = "Palo Alto Unit 42"


@register
class CheckPointResearchCollector(NewsFeedCollector):
    name = "news_checkpoint"
    feed_url = "https://research.checkpoint.com/feed/"
    source_name = "Check Point Research"


@register
class SecurelistCollector(NewsFeedCollector):
    name = "news_securelist"
    feed_url = "https://securelist.com/feed/"
    source_name = "Kaspersky Securelist"


@register
class MicrosoftSecurityCollector(NewsFeedCollector):
    name = "news_msft_security"
    feed_url = "https://www.microsoft.com/en-us/security/blog/feed/"
    source_name = "Microsoft Security Blog"


@register
class ZeroDayInitiativeCollector(NewsFeedCollector):
    name = "news_zdi"
    feed_url = "https://www.zerodayinitiative.com/blog?format=rss"
    source_name = "Zero Day Initiative"


@register
class TenableResearchCollector(NewsFeedCollector):
    name = "news_tenable"
    feed_url = "https://www.tenable.com/blog/feed"
    source_name = "Tenable Research"


@register
class CertCCCollector(NewsFeedCollector):
    name = "news_certcc"
    feed_url = "https://kb.cert.org/vuls/atomfeed/"
    source_name = "CERT/CC"


@register
class NcscUkCollector(NewsFeedCollector):
    name = "news_ncsc_uk"
    feed_url = "https://www.ncsc.gov.uk/api/1/services/v1/all-rss-feed.xml"
    source_name = "NCSC UK"


@register
class JvnCollector(NewsFeedCollector):
    name = "news_jvn"
    feed_url = "https://jvn.jp/en/rss/jvn.rdf"
    source_name = "JVN"


@register
class SansIscCollector(NewsFeedCollector):
    name = "news_sans_isc"
    feed_url = "https://isc.sans.edu/rssfeed_full.xml"
    source_name = "SANS ISC"


@register
class ProjectZeroCollector(NewsFeedCollector):
    name = "news_project_zero"
    feed_url = "https://projectzero.google/feed.xml"
    source_name = "Google Project Zero"


@register
class DataBreachesCollector(NewsFeedCollector):
    name = "news_databreaches"
    feed_url = "https://databreaches.net/feed/"
    source_name = "DataBreaches.net"


@register
class ZeroWireCollector(NewsFeedCollector):
    name = "news_zero_wire"
    feed_url = "https://radar.cloudflare.com/zero-wire/rss"
    source_name = "Cloudflare Zero Wire"

    def _cve_ids(self, entry) -> list[str]:
        # Half the summaries name no CVE. The other body sections also cite unrelated ones.
        body = "".join(c.get("value") or "" for c in entry.get("content", []))
        sections = re.findall(
            r"<h2>(?:Details|Evidence and sources)</h2>(.*?)(?=<h2>|\Z)", body, re.DOTALL
        )
        return sorted(extract_cve_ids(" ".join(sections)))
