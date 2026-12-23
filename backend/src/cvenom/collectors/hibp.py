"""Data breaches from Have I Been Pwned's public catalogue (CC BY 4.0, no key), stored as stories."""

from __future__ import annotations

import logging
from datetime import datetime

from pydantic import ValidationError

from cvenom.collectors.advisories import plain
from cvenom.collectors.base import Collector, CollectorResult, http_get_json, register
from cvenom.schemas import BREACH_SOURCES, NormalizedStory

log = logging.getLogger(__name__)

URL = "https://haveibeenpwned.com/api/v3/breaches"
SOURCE = "Have I Been Pwned"
assert SOURCE in BREACH_SOURCES


@register
class HibpCollector(Collector):
    name = "hibp"
    cadence_seconds = 3600

    async def fetch(self) -> list:
        raw = await http_get_json(URL)
        if not isinstance(raw, list):
            raise ValueError(f"{self.name}: unexpected response shape")
        return raw

    def normalize(self, raw: list) -> CollectorResult:
        stories: list[NormalizedStory] = []
        for b in raw:
            try:
                added = datetime.fromisoformat(b["AddedDate"])
                # The first run stores the whole catalogue, later ones what was added since.
                if self.since is not None and added < self.since:
                    continue
                # Spam lists are nobody's breach; the others were withdrawn or never happened.
                if b.get("IsSpamList") or b.get("IsFabricated") or b.get("IsRetired"):
                    continue
                stories.append(NormalizedStory(
                    url=f"https://haveibeenpwned.com/Breach/{b['Name']}",
                    source=SOURCE,
                    title=f"{b['Title']} data breach: {int(b['PwnCount']):,} accounts",
                    summary=plain(b.get("Description") or ""),
                    published=added,
                    details={
                        "kind": "breach", "name": b["Title"], "domain": b.get("Domain") or None,
                        "breach_date": b.get("BreachDate"), "accounts": int(b["PwnCount"]),
                        "data": [d for d in b.get("DataClasses") or [] if isinstance(d, str)],
                        "verified": bool(b.get("IsVerified")),
                    },
                ))
            except (ValidationError, ValueError, TypeError, KeyError, AttributeError) as exc:
                log.warning("%s: skipping bad breach: %s", self.name, exc)
        return CollectorResult(stories=stories)
