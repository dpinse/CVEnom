"""Security advisories stored as stories (see ADVISORY_SOURCES): GitHub Advisories and CISA ICS.

They link to CVEs and show in the CVE drawer and the Advisories list, but never count toward
Loud. The source names here must match ADVISORY_SOURCES.
"""

from __future__ import annotations

import html
import logging
import re
from datetime import UTC, datetime, timedelta

from pydantic import ValidationError

from cvenom.collectors.base import Collector, CollectorResult, _request, register
from cvenom.collectors.news import NewsFeedCollector
from cvenom.config import get_settings
from cvenom.extract import extract_cve_ids
from cvenom.schemas import ADVISORY_SOURCES, NormalizedCve, NormalizedStory

log = logging.getLogger(__name__)

GHSA_URL = "https://api.github.com/advisories"
GHSA_SOURCE = "GitHub Advisories"
ICS_SOURCE = "CISA ICS"
FIRST_RUN_DAYS = 7
MAX_PAGES = 10
SUMMARY_CHARS = 600
_TAG = re.compile(r"<[^>]+>")
_NEXT = re.compile(r'<([^>]+)>;\s*rel="next"')
_MARKDOWN = re.compile(r"[#*`]+")  # GHSA descriptions are Markdown: drop heading/emphasis marks

assert {GHSA_SOURCE, ICS_SOURCE} <= ADVISORY_SOURCES


def plain(text: str, limit: int = SUMMARY_CHARS) -> str:
    """Tag-stripped, whitespace-collapsed, length-capped text (ingest sanitizes again)."""
    flat = " ".join(html.unescape(_TAG.sub(" ", text)).split())
    return flat if len(flat) <= limit else flat[: limit - 1].rstrip() + "…"


def package_version(package: dict) -> dict | None:
    """GitHub's ">= 1.0, < 1.2.3" as an affected version entry."""
    bounds = dict(re.findall(r"(>=|<=|>|<|=)\s*([^\s,]+)", package.get("vulnerable") or ""))
    if not bounds or not package.get("name") or not package.get("ecosystem"):
        return None
    exact = bounds.get("=")
    return {
        "ecosystem": package["ecosystem"], "product": package["name"],
        "introduced": exact or bounds.get(">=") or bounds.get(">"),
        "fixed": bounds.get("<"), "last_affected": exact or bounds.get("<="), "source": "GHSA",
    }


@register
class GithubAdvisoryCollector(Collector):
    """Reviewed GitHub Security Advisories published since the last run (keyless; GITHUB_TOKEN
    raises the rate limit)."""

    name = "ghsa"
    cadence_seconds = 3600

    async def fetch(self) -> list:
        since = self.since or datetime.now(UTC) - timedelta(days=FIRST_RUN_DAYS)
        headers = {"Accept": "application/vnd.github+json", "X-GitHub-Api-Version": "2022-11-28"}
        token = get_settings().github_token
        if token is not None:
            headers["Authorization"] = f"Bearer {token.get_secret_value()}"
        url: str | None = GHSA_URL
        params: dict | None = {
            "type": "reviewed", "sort": "published", "direction": "desc", "per_page": 100,
            "published": f">={since.date().isoformat()}",
        }
        items: list = []
        for _ in range(MAX_PAGES):
            resp = await _request(url, headers=headers, params=params, retries=3, timeout=30,
                                  max_bytes=20_000_000)
            page = resp.json()
            if not isinstance(page, list):
                raise ValueError(f"{self.name}: unexpected response shape")
            items.extend(page)
            nxt = _NEXT.search(resp.headers.get("link", ""))
            # Follow only GitHub's own API host: the Link header must not redirect the token.
            if not nxt or not nxt.group(1).startswith(GHSA_URL + "?"):
                break
            url, params = nxt.group(1), None
        else:
            log.warning("%s: stopped at MAX_PAGES=%d; window truncated", self.name, MAX_PAGES)
        return items

    def normalize(self, raw: list) -> CollectorResult:
        stories: list[NormalizedStory] = []
        versions: dict[str, list[dict]] = {}
        for adv in raw:
            try:
                if adv.get("withdrawn_at"):
                    continue
                packages = [
                    {
                        "ecosystem": v["package"].get("ecosystem"),
                        "name": v["package"].get("name"),
                        "vulnerable": v.get("vulnerable_version_range"),
                        "patched": v.get("first_patched_version"),
                    }
                    for v in (adv.get("vulnerabilities") or [])[:20]
                    if isinstance(v, dict) and isinstance(v.get("package"), dict)
                ]
                cves = [i.get("value") for i in adv.get("identifiers") or [] if i.get("type") == "CVE"]
                stories.append(
                    NormalizedStory(
                        url=adv["html_url"],
                        source=GHSA_SOURCE,
                        title=adv["summary"],
                        summary=plain(_MARKDOWN.sub("", adv.get("description") or "")),
                        published=datetime.fromisoformat(adv["published_at"]),
                        cve_ids=[adv.get("cve_id"), *cves],
                        details={
                            "kind": "advisory",
                            "advisory_id": adv.get("ghsa_id"),
                            "severity": adv.get("severity"),
                            "packages": packages,
                        },
                    )
                )
                for cve_id in stories[-1].cve_ids:
                    versions.setdefault(cve_id, []).extend(v for p in packages if (v := package_version(p)))
            except (ValidationError, ValueError, TypeError, KeyError, AttributeError) as exc:
                log.warning("%s: skipping bad advisory: %s", self.name, exc)
        return CollectorResult(stories=stories, cves=[
            NormalizedCve(cve_id=c, affected_versions=v) for c, v in versions.items() if v])


@register
class CisaIcsCollector(NewsFeedCollector):
    """CISA ICS advisories RSS. Entries carry the whole advisory as HTML, so the CVE ids are
    taken from the full text and the summary is cut to a short plain-text lead."""

    name = "cisa_ics"
    feed_url = "https://www.cisa.gov/cybersecurity-advisories/ics-advisories.xml"
    source_name = ICS_SOURCE
    cadence_seconds = 3600
    # CISA's CDN answers 403 to requests without Accept-Language (checked 2026-12-11).
    extra_headers = {"Accept-Language": "en"}

    def normalize(self, raw: bytes | None) -> CollectorResult:
        result = super().normalize(raw)
        result.stories = [
            s.model_copy(update={
                "cve_ids": sorted(extract_cve_ids(s.summary)),
                "summary": plain(s.summary.replace("View CSAF", "", 1)),
                "details": {"kind": "advisory"},
            })
            for s in result.stories
        ]
        return result
