"""NVD CVE 2.0 collector."""

from __future__ import annotations

import logging
import re
from datetime import UTC, datetime, timedelta
from typing import Any

from cvenom.collectors import base
from cvenom.collectors.base import Collector, CollectorResult, http_get_json, next_batch, register
from sqlalchemy import select

from cvenom.config import get_settings
from cvenom.models import Cve
from cvenom.schemas import NormalizedCve, Ssvc

log = logging.getLogger(__name__)

NVD_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
PAGE_SIZE = 2000
MAX_WINDOW = timedelta(days=120)  # NVD rejects wider date ranges
DELAY_NO_KEY = 6.0
DELAY_WITH_KEY = 0.6
# CVEs we track with no NVD record (they reached us via KEV, news, PoC lists... but were last
# modified at NVD before our window), fetched one by one per run: ~30 min of requests without a key.
# Per 120-day window: 400k changed records. Over it the run FAILS and the window is not advanced:
# truncating would advance it and lose the remaining updates for good.
MAX_PAGES_PER_WINDOW = 200
BACKFILL_NO_KEY = 300
BACKFILL_WITH_KEY = 1000


async def _sleep(delay: float) -> None:
    # Resolved through base at call time so tests can patch either module.
    await base._sleep(delay)


def _fmt(dt: datetime) -> str:
    return dt.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%S.") + f"{dt.microsecond // 1000:03d}"


def _parse_ts(value: str | None) -> datetime | None:
    if not value:
        return None
    dt = datetime.fromisoformat(value.replace("Z", "+00:00"))
    return dt.replace(tzinfo=UTC) if dt.tzinfo is None else dt.astimezone(UTC)


def _metric(metrics: dict[str, Any]) -> dict[str, Any] | None:
    """The chosen cvssData: V3.1 then V3.0, Primary preferred."""
    for key in ("cvssMetricV31", "cvssMetricV30"):
        entries = metrics.get(key) or []
        if not entries:
            continue
        chosen = next((e for e in entries if e.get("type") == "Primary"), entries[0])
        data = chosen.get("cvssData") or {}
        if data.get("baseScore") is not None:
            return data
    return None


def _ssvc(metrics: dict[str, Any]) -> Ssvc | None:
    """CISA's SSVC assessment; None when absent or in a shape we do not know (never fails the record)."""
    try:
        for entry in metrics.get("ssvcV203") or []:
            data = entry["ssvcData"]
            if data.get("role") != "CISA Coordinator":  # suppliers may publish their own
                continue
            options = {k: v for option in data["options"] for k, v in option.items()}
            return Ssvc(
                exploitation=options["exploitation"],
                automatable=options["automatable"],
                technical_impact=options["technicalImpact"],
            )
    except (AttributeError, KeyError, TypeError, ValueError) as exc:
        log.warning("nvd: ignoring malformed SSVC data: %s", type(exc).__name__)
    return None


def _tolerant_ts(value: object) -> datetime | None:
    """Like _parse_ts but a malformed or non-str value gives None."""
    if not isinstance(value, str):
        return None
    try:
        return _parse_ts(value)
    except ValueError:
        return None


def _cwes(weaknesses: object) -> list[str] | None:
    vals = [
        d.get("value")
        for w in (weaknesses if isinstance(weaknesses, list) else [])
        if isinstance(w, dict)
        for d in (w.get("description") if isinstance(w.get("description"), list) else [])
        if isinstance(d, dict)
    ]
    return vals or None


def _refs(references: object) -> list[dict[str, Any]] | None:
    out = [
        {"url": r.get("url"), "tags": r.get("tags") or []}
        for r in (references if isinstance(references, list) else [])
        if isinstance(r, dict)
    ]
    return out or None


def _has_patch_tag(ref: dict[str, Any]) -> bool:
    tags = ref.get("tags")
    return isinstance(tags, list) and "Patch" in tags


_CPE_SPLIT = re.compile(r"(?<!\\):")
_CPE_UNESCAPE = re.compile(r"\\(.)")


def parse_cpe(criteria: object) -> tuple[str, str, str] | None:
    """(vendor, product, version) from a CPE 2.3 URI; None when it is not one."""
    if not isinstance(criteria, str):
        return None
    parts = _CPE_SPLIT.split(criteria)
    if len(parts) < 6 or parts[0] != "cpe" or parts[1] != "2.3":
        return None
    vendor, product, version = (_CPE_UNESCAPE.sub(r"\1", p).replace("_", " ") for p in parts[3:6])
    if not vendor or not product:
        return None
    return vendor, product, version


def _cpe_versions(configurations: object) -> list[dict] | None:
    """Affected version entries from vulnerable ``cpeMatch`` rows, deduped in order."""
    out: list[dict] = []
    for conf in configurations if isinstance(configurations, list) else []:
        nodes = conf.get("nodes") if isinstance(conf, dict) else None
        for node in nodes if isinstance(nodes, list) else []:
            matches = node.get("cpeMatch") if isinstance(node, dict) else None
            for match in matches if isinstance(matches, list) else []:
                if not isinstance(match, dict) or match.get("vulnerable") is not True:
                    continue
                cpe = parse_cpe(match.get("criteria"))
                if cpe is None:
                    continue
                vendor, product, version = cpe

                def _str(key: str, match: dict = match) -> str | None:
                    value = match.get(key)
                    return value if isinstance(value, str) and value else None

                introduced = _str("versionStartIncluding") or _str("versionStartExcluding")
                fixed = _str("versionEndExcluding")
                last_affected = _str("versionEndIncluding")
                if not (introduced or fixed or last_affected):
                    if version in ("*", "-", ""):
                        continue
                    introduced = last_affected = version
                entry = {
                    "product": product, "vendor": vendor, "ecosystem": None,
                    "introduced": introduced, "fixed": fixed, "last_affected": last_affected,
                    "source": "NVD",
                }
                if entry not in out:
                    out.append(entry)
    return out or None


_NO_NAME = {"", "n/a", "unknown", "unspecified"}
_NO_VERSION = {"", "0", "*", "-", "?", "n/a", "all", "unknown", "unspecified"}
_BOUND = re.compile(r"(>=|<=|>|<|=)\s*([^,<>=]*[^\s,<>=])")


def _cna_bounds(v: dict) -> tuple[str | None, str | None, str | None]:
    """(introduced, fixed, last_affected) of one CVE-record version, all None when it names no version."""

    def _str(key: str) -> str | None:
        value = v.get(key)
        value = value.strip() if isinstance(value, str) else ""
        return None if value.lower() in _NO_VERSION else value

    version, fixed, last = _str("version"), _str("lessThan"), _str("lessThanOrEqual")
    if v.get("versionType") == "git":  # commit hashes have no order
        return None, None, None
    if fixed or last:
        return version, fixed, last
    if v.get("lessThan") or v.get("lessThanOrEqual"):  # "*": every later version
        return version, None, None
    if version and version[0] in "<>=":  # GitHub writes ">= 1.0, < 1.2.3" as the version
        bounds = dict(_BOUND.findall(version))
        exact = bounds.get("=")
        return exact or bounds.get(">=") or bounds.get(">"), bounds.get("<"), exact or bounds.get("<=")
    return version, None, version


def _cna_versions(affected: object) -> list[dict] | None:
    """Affected entries as the CVE's publisher reported them. NVD defers many CVEs and never adds CPEs."""
    out: list[dict] = []
    for block in affected if isinstance(affected, list) else []:
        data = block.get("affectedData") if isinstance(block, dict) else None
        for item in data if isinstance(data, list) else []:
            if not isinstance(item, dict):
                continue
            vendor, product = (
                n.strip() if isinstance(n := item.get(k), str) and n.strip().lower() not in _NO_NAME else None
                for k in ("vendor", "product")
            )
            if not product:
                continue
            versions = item.get("versions")
            versions = [v for v in versions if isinstance(v, dict)] if isinstance(versions, list) else []
            hit = [v for v in versions if v.get("status") == "affected"]
            if item.get("defaultStatus") == "affected":
                # The listed versions are exceptions to "everything", which one range cannot express.
                bounds = [_cna_bounds(v) for v in hit] if len(hit) == len(versions) else []
                bounds = bounds or [(None, None, None)]
            else:
                bounds = [_cna_bounds(v) for v in hit]
            for introduced, fixed, last_affected in bounds:
                entry = {
                    "product": product, "vendor": vendor, "ecosystem": None,
                    "introduced": introduced, "fixed": fixed, "last_affected": last_affected,
                    "source": "CNA",
                }
                if entry not in out:
                    out.append(entry)
    return out or None


def _summary(descriptions: list[dict[str, Any]]) -> str | None:
    for d in descriptions or []:
        if d.get("lang") == "en":
            return d.get("value")
    return None


def _parse_page(page: object) -> list[NormalizedCve]:
    """One NVD API page's records; malformed records are logged and skipped."""
    cves: list[NormalizedCve] = []
    items = page.get("vulnerabilities") if isinstance(page, dict) else None
    for item in items if isinstance(items, list) else []:
        # ALL per-record field access stays inside the try: one poison
        # record must never fail the run (a failed run does not advance
        # the window, so it would fail on the same data forever).
        cve_id = None
        try:
            cve = item.get("cve") or {}
            cve_id = cve.get("id")
            if not cve_id:
                log.warning("nvd: skipping record without id")
                continue
            m = _metric(cve.get("metrics") or {})
            score = m.get("baseScore") if m else None
            refs = _refs(cve.get("references"))
            versions = _cpe_versions(cve.get("configurations")) or _cna_versions(cve.get("affected"))
            # A fix exists when NVD tags a reference "Patch" or names a fixed version
            # (versionEndExcluding), as OSV's "fixed" event does. Neither missing is proof
            # there is none, so NVD only ever says True (upsert keeps it sticky).
            patched = any(_has_patch_tag(r) for r in refs or []) or any(v["fixed"] for v in versions or [])
            cves.append(
                NormalizedCve(
                    cve_id=cve_id,
                    published=_parse_ts(cve.get("published")),
                    last_modified=_tolerant_ts(cve.get("lastModified")),
                    cvss=float(score) if score is not None else None,
                    cvss_vector=m.get("vectorString") if m else None,
                    cvss_severity=m.get("baseSeverity") if m else None,
                    cwes=_cwes(cve.get("weaknesses")),
                    references=refs,
                    patch_available=True if patched else None,
                    summary=_summary(cve.get("descriptions") or []),
                    affected_versions=versions,
                    ssvc=_ssvc(cve.get("metrics") or {}),
                )
            )
        except Exception:
            log.warning("nvd: skipping malformed record %r", cve_id, exc_info=True)
    return cves


class _ParsedPage(list):
    """A page's records, parsed by fetch as the page arrived (see normalize)."""


@register
class NvdCollector(Collector):
    name = "nvd"
    cadence_seconds = 7200

    @classmethod
    def prepare(cls, session, state: dict) -> None:
        """Queue the next tracked CVEs that have no NVD data (only NVD sets last_modified).

        A cursor walks them in id order and wraps, so ids NVD does not know (yet) are only
        retried once every other missing id has had its turn.
        """
        limit = BACKFILL_WITH_KEY if get_settings().nvd_api_key else BACKFILL_NO_KEY
        after = state.get("backfill_after") if isinstance(state.get("backfill_after"), str) else ""
        stmt = select(Cve.cve_id).where(Cve.last_modified.is_(None))
        state["backfill_ids"] = next_batch(session, stmt, Cve.cve_id, after, limit)

    async def fetch(self, since: datetime | None = None) -> list[_ParsedPage]:
        """Each page is parsed as it arrives and its raw JSON dropped: a first run's window holds
        ~100k full records, over 1.5 GB as JSON but a fraction of that parsed."""
        settings = get_settings()
        end = datetime.now(UTC)
        if since is None:
            since = self.since
        if since is None:
            since = end - timedelta(days=settings.backfill_days)
        elif since.tzinfo is None:
            since = since.replace(tzinfo=UTC)

        secret = settings.nvd_api_key
        key = secret.get_secret_value() if secret else None
        headers = {"apiKey": key} if key else None
        delay = DELAY_WITH_KEY if key else DELAY_NO_KEY

        pages: list[_ParsedPage] = []
        first = True
        start = since
        while start < end:
            chunk_end = min(start + MAX_WINDOW, end)
            index = 0
            while True:
                if not first:
                    await _sleep(delay)
                first = False
                page = await http_get_json(
                    NVD_URL,
                    headers=headers,
                    params={
                        "lastModStartDate": _fmt(start),
                        "lastModEndDate": _fmt(chunk_end),
                        "startIndex": index,
                        "resultsPerPage": PAGE_SIZE,
                    },
                )
                pages.append(_ParsedPage(_parse_page(page)))
                index += PAGE_SIZE
                total = page.get("totalResults", 0)
                if index >= total or not page.get("vulnerabilities"):
                    break
                if index >= MAX_PAGES_PER_WINDOW * PAGE_SIZE:
                    raise RuntimeError(
                        f"nvd: more than MAX_PAGES_PER_WINDOW={MAX_PAGES_PER_WINDOW} pages "
                        f"(totalResults={total!r}); window not advanced"
                    )
            start = chunk_end
        # Not persisted: the task queues a fresh batch each run.
        backfill = self.state.pop("backfill_ids", None) or []
        for cve_id in backfill:
            await _sleep(delay)
            try:
                page = await http_get_json(NVD_URL, headers=headers, params={"cveId": cve_id})
            except Exception as exc:  # the backfill never fails the window run: resume here next time
                log.warning("nvd: backfill stopped at %s: %s", cve_id, type(exc).__name__)
                break
            pages.append(_ParsedPage(_parse_page(page)))
            self.state["backfill_after"] = cve_id
        return pages

    def normalize(self, raw: list) -> CollectorResult:
        # fetch returns pages it already parsed; a raw API page (a dict) is parsed here.
        cves: list[NormalizedCve] = []
        for page in raw:
            cves.extend(page if isinstance(page, _ParsedPage) else _parse_page(page))
        return CollectorResult(cves=cves)
