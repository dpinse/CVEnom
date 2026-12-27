"""Which CVEs affect the exact software a user runs."""

from __future__ import annotations

from dataclasses import dataclass

from sqlalchemy import func, select

from cvenom.models import Cve, SoftwareItem, User
from cvenom.vendors import version_entry_key
from cvenom.versions import in_range


@dataclass(frozen=True)
class Match:
    item: SoftwareItem
    confirmed: bool  # False: the CVE names the product, but no source says which versions
    exploited: bool


def software_items(session, user: User | None) -> list[SoftwareItem]:
    if user is None:
        return []
    return list(session.scalars(
        select(SoftwareItem).where(SoftwareItem.user_id == user.id)
        .order_by(func.lower(SoftwareItem.label), SoftwareItem.version, SoftwareItem.id)
    ))


def _broader(key: str) -> list[str]:
    """KEV says "microsoft:windows" where NVD later says "microsoft:windows server 2019"."""
    owner, _, product = key.partition(":")
    words = product.split()
    return [f"{owner}:{' '.join(words[:n])}" for n in range(1, len(words))]


def _affects(key: str, version: str, by_key: dict[str, list[dict]], owners: set[str], names: set[str]) -> bool | None:
    """True = affected, False = maybe (version unknown), None = not affected."""
    entries = by_key.get(key)
    if entries:
        if not version:
            return True
        # No bounds at all: NVD's older records name "windows server 2019" without saying which builds.
        bounds = [(e.get("introduced"), e.get("fixed"), e.get("last_affected")) for e in entries]
        results = [in_range(version, *b) if any(b) else None for b in bounds]
        return True if True in results else False if None in results else None
    if key in names:
        return False
    # Once versions are listed for the vendor, a product missing from them is not affected.
    if key.partition(":")[0] not in owners and names.intersection(_broader(key)):
        return False
    return None


def software_matches(session, items: list[SoftwareItem], ids: list[str] | None = None) -> dict[str, list[Match]]:
    """CVE id -> the items it affects. ``ids`` limits the CVEs looked at."""
    if not items:
        return {}
    wanted = {i.id: f"{i.vendor}:{i.product}" for i in items}
    keys = {k for key in wanted.values() for k in (key, *_broader(key))}
    stmt = select(Cve.cve_id, Cve.kev, Cve.vendor_keys, Cve.affected_versions).where(Cve.vendor_keys.overlap(sorted(keys)))
    if ids is not None:
        stmt = stmt.where(Cve.cve_id.in_(ids))
    out: dict[str, list[Match]] = {}
    entry_keys: dict[tuple, str | None] = {}  # the same few products repeat over thousands of rows
    for cve_id, kev, names, versions in session.execute(stmt):
        by_key: dict[str, list[dict]] = {}
        owners: set[str] = set()
        for e in versions or []:
            raw = (e.get("vendor"), e.get("ecosystem"), e.get("product"))
            if raw not in entry_keys:
                entry_keys[raw] = version_entry_key(e)
            if entry_keys[raw]:
                by_key.setdefault(entry_keys[raw], []).append(e)
                if e.get("source") != "CNA":  # publishers name products too loosely to rule others out
                    owners.add(entry_keys[raw].partition(":")[0])
        names = set(names)
        for item in items:
            hit = _affects(wanted[item.id], item.version, by_key, owners, names)
            if hit is not None:
                out.setdefault(cve_id, []).append(Match(item, hit, kev))
    return out
