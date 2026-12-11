"""Find threat-actor names in story text and link stories to actors."""

from __future__ import annotations

import re
import uuid
from collections.abc import Iterable

from sqlalchemy import select
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.orm import Session

from cvenom.models import Story, StoryActorLink, ThreatActor

MIN_NAME_LEN = 4
# Names that are common words or products in security news, even case-sensitive and whole-word.
_DENY = frozenset({
    "Agent", "Alpha", "Anchor", "Apple", "Aqua", "Axiom", "Bitter", "Blackout", "Bronze",
    "Cadet", "Carbon", "Chimera", "Cobalt", "Copper", "Crypto", "Dragon", "Dropping Elephant",
    "Dust", "Earth", "Eclipse", "Equation", "Evil", "Ghost", "Gold", "Hacker", "Hidden",
    "Hydra", "Inception", "Iron", "Lucky", "Machete", "Magic", "Mercury", "Molerats",
    "Night", "Nightmare", "Nobelium", "Patchwork", "Phantom", "Phoenix", "Platinum",
    "Poseidon", "Python", "Rocket", "Scarlet", "Shadow", "Silence", "Silver", "Snake",
    "Spider", "Storm", "Strider", "Thrip", "Titan", "Tropic", "Turbine", "Viking", "Volt",
    "Windows", "Winnti", "Zinc",
})
_SHAPED = re.compile(r"\d|[a-z][A-Z]|\s")  # a digit, an inner capital, or more than one word


def _usable(name: str, *, canonical: bool) -> bool:
    """A name we will search for: long enough, not a deny-listed word, and either the actor's
    canonical name or an alias with some shape (digit, inner capital or several words).

    shortcut: single plain-word aliases ("Snake", "Strontium") are skipped to avoid false hits;
    revisit with a per-alias allow list if real coverage gaps show up.
    """
    if len(name) < MIN_NAME_LEN or name in _DENY or not any(c.isupper() for c in name):
        return False
    return canonical or bool(_SHAPED.search(name))


class ActorMatcher:
    """Case-sensitive whole-word matcher over actor names and aliases.

    A name shared by two actors is ambiguous and dropped.
    """

    def __init__(self, actors: Iterable[tuple[uuid.UUID, str, list]]) -> None:
        owners: dict[str, set[uuid.UUID]] = {}
        for actor_id, name, aliases in actors:
            names = {name: True} | {a: False for a in aliases if isinstance(a, str) and a != name}
            for n, canonical in names.items():
                if _usable(n, canonical=canonical):
                    owners.setdefault(n, set()).add(actor_id)
        self._owner = {n: next(iter(ids)) for n, ids in owners.items() if len(ids) == 1}
        names = sorted(self._owner, key=len, reverse=True)  # longest first: "APT28" before "APT2"
        self._re = (
            re.compile(r"(?<![\w-])(?:" + "|".join(map(re.escape, names)) + r")(?![\w-])")
            if names else None
        )

    def find(self, text: str) -> set[uuid.UUID]:
        if self._re is None or not text:
            return set()
        return {self._owner[m.group(0)] for m in self._re.finditer(text)}


def load_matcher(session: Session) -> ActorMatcher:
    return ActorMatcher(session.execute(select(ThreatActor.id, ThreatActor.name, ThreatActor.aliases)).all())


def link_actors(session: Session, story_id: int, actor_ids: set[uuid.UUID]) -> None:
    if actor_ids:
        session.execute(
            pg_insert(StoryActorLink)
            .values([{"story_id": story_id, "actor_id": a} for a in sorted(actor_ids)])
            .on_conflict_do_nothing()
        )


def relink_recent_stories(session: Session, matcher: ActorMatcher, since) -> int:
    """Link stories published since ``since`` to the actors they name. Returns links attempted."""
    n = 0
    for sid, title, summary in session.execute(
        select(Story.id, Story.title, Story.summary).where(Story.published >= since)
    ):
        found = matcher.find(f"{title} {summary}")
        link_actors(session, sid, found)
        n += len(found)
    return n
