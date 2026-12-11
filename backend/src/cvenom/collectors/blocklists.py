"""Keyless IP blocklists as indicators: Tor exit nodes and Spamhaus DROP/DROPv6.

Spamhaus terms: free to use (commercial included) with credit to The Spamhaus Project,
automated downloads at most hourly (we fetch twice a day), each install fetches its own copy.
"""

from __future__ import annotations

import ipaddress
import json
import logging
from datetime import UTC, datetime

from pydantic import ValidationError

from cvenom.collectors.base import Collector, CollectorResult, http_get_text, register
from cvenom.schemas import NormalizedIndicator

log = logging.getLogger(__name__)

TOR_URL = "https://check.torproject.org/torbulkexitlist"
DROP_URLS = (
    "https://www.spamhaus.org/drop/drop_v4.json",
    "https://www.spamhaus.org/drop/drop_v6.json",
)
DROP_REF = "https://www.spamhaus.org/sbl/query/{sblid}"
# A truncated or empty list must not look like "everything left the list".
MIN_TOR_EXITS = 100


@register
class TorExitCollector(Collector):
    name = "tor_exits"
    cadence_seconds = 3600

    async def fetch(self) -> str:
        return await http_get_text(TOR_URL, max_bytes=2_000_000)

    def normalize(self, raw: str) -> CollectorResult:
        now = datetime.now(UTC)
        out: list[NormalizedIndicator] = []
        for line in raw.splitlines():
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            try:
                out.append(
                    NormalizedIndicator(
                        source="tor", type="ip", value=line, threat="tor_exit",
                        tags=["tor"], first_seen=now, last_seen=now,
                    )
                )
            except (ValidationError, ValueError) as exc:
                log.warning("%s: skipping bad line: %s", self.name, exc)
        if len(out) < MIN_TOR_EXITS:
            raise ValueError(f"{self.name}: only {len(out)} exits parsed; list looks truncated")
        return CollectorResult(indicators=out)


@register
class SpamhausDropCollector(Collector):
    name = "spamhaus_drop"
    cadence_seconds = 43200

    async def fetch(self) -> list[str]:
        return [await http_get_text(url, max_bytes=5_000_000) for url in DROP_URLS]

    def normalize(self, raw: list[str]) -> CollectorResult:
        now = datetime.now(UTC)
        out: list[NormalizedIndicator] = []
        for body in raw:
            for line in body.splitlines():
                try:
                    rec = json.loads(line) if line.strip() else None
                    if not isinstance(rec, dict) or "cidr" not in rec:
                        continue  # blank or the trailing metadata record
                    ipaddress.ip_network(rec["cidr"], strict=False)
                    sblid = rec.get("sblid") if isinstance(rec.get("sblid"), str) else None
                    out.append(
                        NormalizedIndicator(
                            source="spamhaus_drop", type="cidr", value=rec["cidr"],
                            threat="drop", tags=[t for t in (sblid, rec.get("rir")) if isinstance(t, str)],
                            reference=DROP_REF.format(sblid=sblid) if sblid else None,
                            first_seen=now, last_seen=now,
                        )
                    )
                except (ValidationError, ValueError, TypeError) as exc:
                    log.warning("%s: skipping bad record: %s", self.name, exc)
        if not out:
            raise ValueError(f"{self.name}: no ranges parsed")
        return CollectorResult(indicators=out)
