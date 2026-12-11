"""Threat-actor catalog from the MISP galaxy (CC0/BSD-2). Stories are linked to actors by name."""

from __future__ import annotations

import json
import logging
import re

from pydantic import ValidationError

from cvenom.collectors.base import Collector, CollectorResult, http_get_conditional, register
from cvenom.schemas import MITRE_GROUP_RE, NormalizedActor

log = logging.getLogger(__name__)

GALAXY_URL = "https://raw.githubusercontent.com/MISP/misp-galaxy/main/clusters/threat-actor.json"
MIN_ACTORS = 100  # a much smaller catalog means a broken download, not a real change
_MITRE_REF = re.compile(r"attack\.mitre\.org/groups/(G\d{4})", re.ASCII)


def _mitre_id(meta: dict) -> str | None:
    for entry in meta.get("name-attribution") or []:
        name = entry.split(":", 1)[0] if isinstance(entry, str) else ""
        if MITRE_GROUP_RE.fullmatch(name):
            return name
    for ref in meta.get("refs") or []:
        m = _MITRE_REF.search(ref) if isinstance(ref, str) else None
        if m:
            return m.group(1)
    return None


def _aliases(meta: dict) -> list[str]:
    names = [s for s in meta.get("synonyms") or [] if isinstance(s, str)]
    # name-attribution is "Name:uuid"; MITRE ids (G0007) are not names people write.
    for entry in meta.get("name-attribution") or []:
        name = entry.split(":", 1)[0] if isinstance(entry, str) else ""
        if name and not MITRE_GROUP_RE.fullmatch(name):
            names.append(name)
    return names


@register
class MispActorsCollector(Collector):
    name = "misp_actors"
    cadence_seconds = 86400
    _etag: str | None = None

    async def fetch(self) -> bytes | None:
        status, body, headers = await http_get_conditional(
            GALAXY_URL, etag=self.state.get("etag"), max_bytes=20_000_000, timeout=60
        )
        self._etag = headers.get("etag")
        return None if status == 304 else body

    def normalize(self, raw: bytes | None) -> CollectorResult:
        if raw is None:
            return CollectorResult()  # unchanged: actors=None leaves the catalog alone
        values = json.loads(raw).get("values")
        if not isinstance(values, list):
            raise ValueError(f"{self.name}: no values list")
        actors: list[NormalizedActor] = []
        for v in values:
            try:
                meta = v.get("meta") if isinstance(v.get("meta"), dict) else {}
                actors.append(
                    NormalizedActor(
                        id=v["uuid"],
                        name=v["value"],
                        aliases=[a for a in _aliases(meta) if a != v["value"]],
                        country=meta.get("country"),
                        description=v.get("description") or "",
                        mitre_id=_mitre_id(meta),
                        refs=meta.get("refs") or [],
                    )
                )
            except (ValidationError, ValueError, TypeError, KeyError, AttributeError) as exc:
                log.warning("%s: skipping bad actor: %s", self.name, exc)
        if len(actors) < MIN_ACTORS:
            raise ValueError(f"{self.name}: only {len(actors)} actors parsed")
        if self._etag:  # committed only with an accepted body
            self.state["etag"] = self._etag
        return CollectorResult(actors=actors)
