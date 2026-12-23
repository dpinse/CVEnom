"""Cisco, Fortinet and Palo Alto Networks security advisories, as advisory stories (ADVISORY_SOURCES).

They name the vendor, and Fortinet and Palo Alto the affected versions, days or weeks before NVD does.
"""

from __future__ import annotations

import asyncio
import html
import json
import logging
import re
from datetime import datetime

import httpx
from pydantic import ValidationError

from cvenom.collectors.advisories import plain
from cvenom.collectors.base import Collector, CollectorResult, ResponseTooLarge, http_get_json, register
from cvenom.collectors.news import NewsFeedCollector
from cvenom.extract import extract_cve_ids
from cvenom.schemas import ADVISORY_SOURCES, NormalizedCve, NormalizedStory
from cvenom.vendors import keys_for

log = logging.getLogger(__name__)

CISCO_SOURCE = "Cisco PSIRT"
FORTINET_SOURCE = "Fortinet PSIRT"
PALO_ALTO_SOURCE = "Palo Alto Networks PSIRT"
CSAF_PREFIX = "https://filestore.fortinet.com/fortiguard/psirt/"
CSAF_PER_RUN = 60  # the feed lists 50
CSAF_PARALLEL = 4
_BAD = (ValidationError, ValueError, TypeError, KeyError, AttributeError)

assert {CISCO_SOURCE, FORTINET_SOURCE, PALO_ALTO_SOURCE} <= ADVISORY_SOURCES


def _cves(vendor: str, versions: dict[str, list[dict]]) -> list[NormalizedCve]:
    """One record per CVE. No version entries = "not provided", so stored ones stay."""
    return [
        NormalizedCve(
            cve_id=cve_id,
            vendor_keys=[k for v in entries for k in keys_for(vendor, v["product"])] or keys_for(vendor),
            affected_versions=entries or None,
        )
        for cve_id, entries in versions.items()
    ]


@register
class CiscoAdvisoryCollector(NewsFeedCollector):
    name = "cisco_psirt"
    feed_url = "https://sec.cloudapps.cisco.com/security/center/psirtrss20/CiscoSecurityAdvisory.xml"
    source_name = CISCO_SOURCE
    cadence_seconds = 3600

    def normalize(self, raw: bytes | None) -> CollectorResult:
        result = super().normalize(raw)
        # The feed repeats the CVE ids in each entry's text; the link carries tracking parameters.
        stories = [
            s.model_copy(update={
                "url": s.url.partition("?")[0],
                "cve_ids": sorted(extract_cve_ids(f"{s.title} {s.summary}")),
                "summary": plain(s.summary),
                "details": {"kind": "advisory"},
            })
            for s in result.stories
        ]
        return CollectorResult(stories=stories, cves=_cves("Cisco", {c: [] for s in stories for c in s.cve_ids}))


_FORTI_RANGE = re.compile(r"(?P<p>.+?)\s*(?:>=?(?P<lo>[\w.-]+))?\|?(?:<(?P<incl>=?)(?P<hi>[\w.-]+))?")
_FORTI_EXACT = re.compile(r"(?P<p>.+?)\s+(?P<v>\d[\w.-]*)(?P<all>\s+all versions)?", re.IGNORECASE)


def fortinet_version(product_id: str) -> dict | None:
    """ "FortiWeb >=8.0.2|<=8.0.5", "FortiWeb 7.2.12", "FortiOS 6.4 all versions" -> an affected version entry."""
    if m := _FORTI_EXACT.fullmatch(product_id):
        v = m["v"]
        # A whole branch has no upper bound we know: ".99999" stands for its last release.
        lo, last, fixed = (v, f"{v}.99999", None) if m["all"] else (v, v, None)
    elif (m := _FORTI_RANGE.fullmatch(product_id)) and (m["lo"] or m["hi"]):
        lo, last, fixed = m["lo"], m["hi"] if m["incl"] else None, None if m["incl"] else m["hi"]
    else:
        return None
    return {"vendor": "Fortinet", "product": m["p"], "introduced": lo, "fixed": fixed, "last_affected": last,
            "source": "Fortinet"}


@register
class FortinetAdvisoryCollector(NewsFeedCollector):
    """The RSS often leaves out the CVE id, so each new advisory's CSAF file is read as well."""

    name = "fortinet_psirt"
    feed_url = "https://filestore.fortinet.com/fortiguard/rss/ir.xml"
    source_name = FORTINET_SOURCE
    cadence_seconds = 3600

    async def fetch(self) -> tuple[bytes | None, dict]:
        raw = await super().fetch()
        entries = self._entries(raw) or []
        done = set(self.state.get("done") or [])
        links = {
            e["link"]: e["csaf_link"] for e in entries
            if e.get("link") and str(e.get("csaf_link") or "").startswith(CSAF_PREFIX) and e["link"] not in done
        }
        gate = asyncio.Semaphore(CSAF_PARALLEL)

        async def get(link: str, url: str) -> tuple[str, object]:
            async with gate:
                try:
                    return link, await http_get_json(url, retries=2, max_bytes=5_000_000)
                except (httpx.HTTPError, ResponseTooLarge, json.JSONDecodeError) as exc:
                    log.warning("%s: no CSAF for %s: %s", self.name, link, type(exc).__name__)
                    return link, None

        docs = dict(await asyncio.gather(*(get(k, v) for k, v in list(links.items())[:CSAF_PER_RUN])))
        # Kept to the feed's own entries, so it cannot grow.
        self.state["done"] = [e["link"] for e in entries if e.get("link") in done or docs.get(e.get("link"))] or list(done)
        if any(d is None for d in docs.values()):
            self._pending_validators = {}  # a 304 next time would never retry the missing ones
        return raw, docs

    def normalize(self, raw: tuple[bytes | None, dict]) -> CollectorResult:
        feed, docs = raw
        if not feed:
            return CollectorResult()
        stories: list[NormalizedStory] = []
        versions: dict[str, list[dict]] = {}
        for s in super().normalize(feed).stories:
            doc = docs.get(s.url)
            if not isinstance(doc, dict):  # read on an earlier run, or to be retried
                continue
            ids: set[str] = extract_cve_ids(s.title)
            try:
                for vuln in doc.get("vulnerabilities") or []:
                    found = extract_cve_ids(str(vuln.get("cve") or ""))
                    ids |= found
                    affected = (vuln.get("product_status") or {}).get("known_affected") or []
                    entries = [v for p in affected if (v := fortinet_version(str(p)))]
                    for cve_id in found:
                        versions.setdefault(cve_id, []).extend(entries)
            except _BAD as exc:
                log.warning("%s: bad CSAF for %s: %s", self.name, s.url, type(exc).__name__)
            for cve_id in ids:
                versions.setdefault(cve_id, [])
            stories.append(s.model_copy(update={
                "cve_ids": sorted(ids), "summary": plain(s.summary), "details": {"kind": "advisory"},
            }))
        return CollectorResult(stories=stories, cves=_cves("Fortinet", versions))


_PAN_FIX = re.compile(r"<\s*(\d[\w.-]*)")
_PAN_BRANCH = re.compile(r"(?P<p>.+?)\s+(?P<b>\d+(?:\.\d+)*)")


def palo_alto_versions(branch: str, affected: str) -> list[dict]:
    """ "PAN-OS 12.1", "< 12.1.4-h16, < 12.1.7-h16": every hotfix train has its own fix, so a release is
    affected from just after the previous fixed train up to its own fix."""
    m = _PAN_BRANCH.fullmatch(branch.strip())
    if not m:
        return []
    out, start = [], m["b"]
    for fixed in _PAN_FIX.findall(affected):
        out.append({"vendor": "Palo Alto Networks", "product": m["p"], "introduced": start, "fixed": fixed,
                    "last_affected": None, "source": "Palo Alto Networks"})
        *head, last = fixed.partition("-")[0].split(".")
        start = ".".join([*head, str(int(last) + 1)]) if last.isdigit() else fixed
    return out


@register
class PaloAltoAdvisoryCollector(Collector):
    name = "paloalto_psirt"
    cadence_seconds = 3600
    url = "https://security.paloaltonetworks.com/json/"

    async def fetch(self) -> list:
        raw = await http_get_json(self.url, params={"sort": "-date"})
        if not isinstance(raw, list):
            raise ValueError(f"{self.name}: unexpected response shape")
        return raw

    def normalize(self, raw: list) -> CollectorResult:
        stories: list[NormalizedStory] = []
        versions: dict[str, list[dict]] = {}
        for adv in raw:
            try:
                adv_id = adv["ID"]
                if not re.fullmatch(r"[A-Z]+(?:-[A-Z]+)*-\d{4}-\d{4,7}", adv_id):
                    raise ValueError("unexpected ID")
                text = " ".join(p["value"] for p in adv.get("problem") or [] if isinstance(p.get("value"), str))
                ids = extract_cve_ids(f"{adv_id} {adv['title']} {text}")
                stories.append(NormalizedStory(
                    url=f"https://security.paloaltonetworks.com/{adv_id}",
                    source=PALO_ALTO_SOURCE,
                    title=adv["title"],
                    summary=plain(html.escape(text)),
                    published=datetime.fromisoformat(adv["date"]),
                    cve_ids=sorted(ids),
                    details={"kind": "advisory", "advisory_id": adv_id, "severity": adv.get("baseSeverity")},
                ))
                for cve_id in ids:
                    versions.setdefault(cve_id, [])
                if adv_id in ids:
                    for branch, affected in zip(adv.get("version") or [], adv.get("affected") or [], strict=False):
                        versions[adv_id].extend(palo_alto_versions(str(branch), str(affected)))
            except _BAD as exc:
                log.warning("%s: skipping bad advisory: %s", self.name, exc)
        return CollectorResult(stories=stories, cves=_cves("Palo Alto Networks", versions))

