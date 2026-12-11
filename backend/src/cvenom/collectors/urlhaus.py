"""URLhaus (abuse.ch): recent malware-distribution URLs as indicators. Needs ABUSECH_AUTH_KEY."""

from __future__ import annotations

import logging

from cvenom.collectors.abusech import _SKIP, _parse_dt
from cvenom.collectors.base import Collector, CollectorResult, http_get_json, register
from cvenom.config import get_settings
from cvenom.schemas import NormalizedIndicator

log = logging.getLogger(__name__)

# The newest 1000 URLs; at the hourly cadence that covers URLhaus' usual volume.
RECENT_URL = "https://urlhaus-api.abuse.ch/v1/urls/recent/limit/1000/"


@register
class UrlhausCollector(Collector):
    name = "urlhaus"
    cadence_seconds = 3600

    async def run(self) -> CollectorResult:
        if get_settings().abusech_auth_key is None:
            log.debug("%s: no ABUSECH_AUTH_KEY configured; collector disabled", self.name)
            return CollectorResult()
        return await super().run()

    async def fetch(self) -> dict:
        key = get_settings().abusech_auth_key.get_secret_value()
        return await http_get_json(RECENT_URL, headers={"Auth-Key": key}, max_bytes=10_000_000)

    def normalize(self, raw: dict) -> CollectorResult:
        if not isinstance(raw, dict):
            raise ValueError(f"{self.name}: unexpected response shape")
        status = raw.get("query_status")
        if status == "no_results":
            return CollectorResult()
        if status != "ok" or not isinstance(raw.get("urls"), list):
            raise ValueError(f"{self.name}: query_status {status!r}")
        out: list[NormalizedIndicator] = []
        for rec in raw["urls"]:
            try:
                added = _parse_dt(rec.get("date_added"))
                if added is None:
                    raise ValueError("no parseable date")
                out.append(
                    NormalizedIndicator(
                        source="urlhaus",
                        type="url",
                        value=rec["url"],
                        threat=rec.get("threat"),
                        tags=[f"status:{rec.get('url_status')}", *(rec.get("tags") or [])],
                        reference=rec.get("urlhaus_reference"),
                        first_seen=added,
                        last_seen=added,
                    )
                )
            except _SKIP as exc:
                log.warning("%s: skipping bad URL record: %s", self.name, exc)
        return CollectorResult(indicators=out)
