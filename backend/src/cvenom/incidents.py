"""Which stories cover the same incident: they name the same CVE, or each repeats the other's rarer headline words."""

from __future__ import annotations

import html
import math
import re
import unicodedata
from collections import Counter
from datetime import timedelta
from itertools import combinations

from sqlalchemy import func, select

from cvenom.collectors.news import _BREACH
from cvenom.models import Cve, CveEvent, Story
from cvenom.readmodels import _story_dicts, product_label, story_detail
from cvenom.schemas import BREACH_SOURCES

WINDOW = timedelta(days=14)
TITLE_WINDOW = timedelta(days=7)
MAX_SCAN = 3000
# A roundup names many CVEs without being about any of them.
MAX_CVES = 5
# Tuned on four weeks of real stories: lower joins unrelated "critical flaw" ones.
MIN_SIMILARITY = 0.42
LEAD_CHARS = 600  # some feeds carry the whole article, which would match everything
EVENT_KINDS = ("published", "poc_published", "kev_added")

_WORD = re.compile(r"[a-z0-9]+(?:[.,]\d+)*")
_INITIALS = re.compile(r"\b(?:[a-z]\.){2,}")
_NOISE = re.compile(r"<[^>]+>|cve-\d+-\d+|https?://\S+")
_CALENDAR = frozenset(
    "january february march april may june july august september october november december monday tuesday wednesday "
    "thursday friday saturday sunday mon tue wed thu fri sat sun week year 2025 2026 2027 2028".split()
)
_STOP = _CALENDAR | frozenset(
    "a about after against all amid an and are as at be been before by can could first for from had has have her his how "
    "in into is it its may more new no not now of on one or other our out over say says than that the their these they "
    "this those three to two under up use used using via was were what who why will with you your".split()
)


def words(raw: str) -> frozenset[str]:
    text = unicodedata.normalize("NFKD", html.unescape(raw))
    text = "".join(c for c in text if not unicodedata.combining(c)).lower()
    text = _INITIALS.sub(lambda m: m[0].replace(".", ""), _NOISE.sub(" ", text))
    return frozenset(
        w[:-1] if len(w) > 4 and w.endswith("s") else w for w in _WORD.findall(text) if len(w) > 1 and w not in _STOP
    )


class Coverage:
    """Which of ``stories`` (API dicts) belong together. A word counts for more the fewer stories use it."""

    def __init__(self, stories: list[dict]):
        self.stories = stories
        self._title = [words(s["title"]) for s in stories]
        self._text = [t | words(s["summary"][:LEAD_CHARS]) for t, s in zip(self._title, stories, strict=True)]
        self._cves = [frozenset(s["cve_ids"]) if len(s["cve_ids"]) <= MAX_CVES else frozenset() for s in stories]
        used = Counter(w for ws in self._text for w in ws)
        self._weight = {w: math.log(1 + len(stories) / n) ** 2 for w, n in used.items()}
        self._total = [sum(self._weight[w] for w in ws) or 1.0 for ws in self._title]

    def _found(self, i: int, j: int) -> float:
        """The share of headline ``i`` (by weight) that story ``j`` repeats."""
        shared = self._title[i] & self._text[j]
        return sum(self._weight[w] for w in shared) / self._total[i] if len(shared) > 1 else 0.0

    def _victim(self, i: int) -> frozenset[str]:
        s = self.stories[i]
        return words(s["title"].rpartition(" data breach: ")[0]) if s["source"] in BREACH_SOURCES else frozenset()

    def same(self, i: int, j: int) -> bool:
        if self._cves[i] & self._cves[j]:
            return True
        a, b = self.stories[i], self.stories[j]
        # One outlet's own look-alike headlines are a series ("Stormcast for Monday"), not coverage.
        if a["source"] == b["source"]:
            return False
        apart = abs(a["published"] - b["published"])
        for x, y in ((i, j), (j, i)):
            if victim := self._victim(x):  # a breach record: its name in a headline about a breach
                return apart <= WINDOW and victim <= self._title[y] and bool(_BREACH.search(self.stories[y]["title"]))
        return apart <= TITLE_WINDOW and self._found(i, j) + self._found(j, i) >= 2 * MIN_SIMILARITY

    def around(self, i: int) -> list[int]:
        return [j for j in range(len(self.stories)) if j != i and self.same(i, j)]

    def groups(self) -> list[tuple[int, list[int]]]:
        """(lead, the rest), most covered first; each story in one group. Direct links only, so a chain of
        half-related stories does not merge into one."""
        near: dict[int, list[int]] = {i: [] for i in range(len(self.stories))}
        for i, j in combinations(near, 2):  # same() is symmetric: test each pair once
            if self.same(i, j):
                near[i].append(j)
                near[j].append(i)
        out: list[tuple[int, list[int]]] = []
        taken: set[int] = set()
        for i in sorted(near, key=lambda i: (-len(near[i]), i)):
            if i in taken:
                continue
            rest = [j for j in near[i] if j not in taken]
            taken.update((i, *rest))
            out.append((i, rest))
        return sorted(out, key=lambda g: -len(g[1]))


def story_coverage(session, url: str, hidden: frozenset[str], never: frozenset[str]) -> dict | None:
    """One story, the others about the same thing (oldest first), and what happened to its CVEs."""
    seed = story_detail(session, url, hidden)
    if seed is None:
        return None
    rows = session.scalars(
        select(Story).where(
            Story.published.between(seed["published"] - WINDOW, seed["published"] + WINDOW),
            Story.source.not_in(never), Story.url != url,
        ).order_by(func.abs(func.extract("epoch", Story.published - seed["published"])), Story.id).limit(MAX_SCAN)
    ).all()
    cov = Coverage([seed, *_story_dicts(session, rows)])
    articles = sorted((cov.stories[j] for j in cov.around(0)), key=lambda s: (s["published"], s["url"]))
    named = Counter(c for s in articles if len(s["cve_ids"]) <= MAX_CVES for c in s["cve_ids"])
    ids = list(dict.fromkeys([*seed["cve_ids"][:MAX_CVES], *(c for c, n in named.most_common() if n > 1)]))[:MAX_CVES]
    cves = session.scalars(select(Cve).where(Cve.cve_id.in_(ids))).all()
    events = session.execute(
        select(CveEvent.cve_id, CveEvent.kind, func.min(CveEvent.occurred_at).label("at"))
        .where(CveEvent.cve_id.in_(ids), CveEvent.kind.in_(EVENT_KINDS), CveEvent.source.not_in(hidden))
        .group_by(CveEvent.cve_id, CveEvent.kind).order_by("at")
    ).all()
    return {
        "story": seed,
        "articles": articles,
        "cves": [
            {"cve_id": c.cve_id, "cvss": c.cvss, "kev": c.kev, "epss_percentile": c.epss_percentile,
             "product": product_label(c)}
            for c in sorted(cves, key=lambda c: ids.index(c.cve_id))
        ],
        "events": [e._asdict() for e in events],
    }
