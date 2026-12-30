"""ProjectDiscovery Nuclei: which CVEs have a public detection template.

One file in the nuclei-templates repository lists them all, one JSON object per line. NVD rarely
links to templates, so its references alone miss most of them (Log4Shell included).
Enrich-only: it marks CVEs we already track and never stub-creates one.
"""

from __future__ import annotations

import json
import logging
import re
from datetime import UTC, datetime

from cvenom.collectors.base import Collector, CollectorResult, http_get_conditional, register
from cvenom.schemas import NormalizedCve, NormalizedCveEvent

log = logging.getLogger(__name__)

INDEX_URL = "https://raw.githubusercontent.com/projectdiscovery/nuclei-templates/main/cves.json"
TEMPLATE_URL = "https://github.com/projectdiscovery/nuclei-templates/blob/main/"
SOURCE = "Nuclei templates"  # same as timeline.derived_events, so one CVE never gets two entries
MIN_CVES = 1000  # far fewer means a truncated or reformatted file, not a real change
_PATH = re.compile(r"(?:[\w-][\w.-]*/)+[\w-][\w.-]*\.yaml", re.ASCII)


def parse_index(text: str) -> dict[str, NormalizedCve]:
    out: dict[str, NormalizedCve] = {}
    for line in text.splitlines():
        try:
            rec = json.loads(line)
            if _PATH.fullmatch(rec["file_path"]):
                cve = NormalizedCve(cve_id=rec["ID"], nuclei_url=TEMPLATE_URL + rec["file_path"])
                out[cve.cve_id] = cve
        except (KeyError, TypeError, ValueError):  # incl. JSON and pydantic errors
            continue
    return out


@register
class NucleiCollector(Collector):
    name = "nuclei"
    cadence_seconds = 21600
    enrich_only = True

    async def fetch(self) -> bytes:
        # No ETag: an unchanged file still has to reach the CVEs first tracked since the last run.
        _, body, _ = await http_get_conditional(INDEX_URL, max_bytes=20_000_000, timeout=60)
        return body

    def normalize(self, raw: bytes) -> CollectorResult:
        # shortcut: a template removed upstream keeps its link, clear it if that ever proves common.
        cves = parse_index(raw.decode("utf-8", "replace"))
        if len(cves) < MIN_CVES:
            raise ValueError(f"{self.name}: only {len(cves)} CVEs parsed")
        # The file has no dates: the first run only records what exists, later additions are news.
        prior = self.state.get("seen")
        seen = set(prior) if isinstance(prior, list) else set(cves)
        now = datetime.now(UTC)
        events = [
            NormalizedCveEvent(
                cve_id=c, kind="detection", occurred_at=now, source=SOURCE,
                detail={"url": cves[c].nuclei_url},
            )
            for c in sorted(set(cves) - seen)
        ]
        self.state["seen"] = sorted(seen | set(cves))
        return CollectorResult(cves=list(cves.values()), cve_events=events)
