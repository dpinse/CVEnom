"""Version ordering across vendors: numbers compare as numbers, "rc" sorts before the release,
"-h42" / "p1" / OpenSSL's "k" after it."""

from __future__ import annotations

import re

_PART = re.compile(r"\d+|[a-z]+")
_PRE = frozenset(("alpha", "beta", "canary", "dev", "pre", "preview", "rc", "snapshot"))
_PRE_NUMBERED = frozenset("abcm")  # 3.9.0b1 is a beta, but OpenSSL 1.1.1b is a release
_END = (1,)


def version_key(version: str) -> tuple | None:
    """Sortable key; None when there is no number to compare."""
    parts = _PART.findall(version.lower().split("+")[0])
    while parts and not parts[0].isdigit():  # "v1.2", "release 4"
        parts.pop(0)
    if not parts:
        return None
    # 10.0 is 10, and 2.0rc1 comes before 2: zeros that end a run of numbers say nothing.
    kept: list[str] = []
    for p in reversed(parts):
        if not (p.strip("0") == "" and (not kept or not kept[0].isdigit())):
            kept.insert(0, p)
    parts = kept or ["0"]
    out: list[tuple] = []
    for i, p in enumerate(parts):
        numbered = i + 1 < len(parts) and parts[i + 1].isdigit()
        if p.isdigit():
            out.append((2, int(p)))
        else:
            out.append((0 if p in _PRE or (p in _PRE_NUMBERED and numbered) else 3, p))
    return (*out, _END)


def in_range(version: str, introduced: str | None, fixed: str | None, last_affected: str | None) -> bool | None:
    """Is ``version`` affected by one entry? None when it cannot be compared."""
    v = version_key(version)
    if v is None:
        return None
    for bound, outside in (
        (introduced, lambda b: v < b), (fixed, lambda b: v >= b), (last_affected, lambda b: v > b),
    ):
        if bound:
            key = version_key(bound)
            if key is None:
                return None
            if outside(key):
                return False
    return True
