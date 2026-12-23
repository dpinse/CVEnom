"""The daily brief as a plain-text email, sent at each user's chosen local hour."""

from __future__ import annotations

import html
import logging
from datetime import datetime
from zoneinfo import ZoneInfo

from sqlalchemy import select, update

from cvenom.alerts.email import send_text
from cvenom.alerts.sinks import SinkError
from cvenom.config import get_settings
from cvenom.models import Cve, User
from cvenom.readmodels import product_label
from cvenom.schemas import NOT_NEWS
from cvenom.watch import build_brief

log = logging.getLogger(__name__)

# A failed or late email is retried for this long after the chosen hour, then waits for tomorrow's,
# which covers the missed day as well.
SEND_WINDOW_H = 3
LINE_MAX = 200
# ransomware.live posts are never brief headlines (see api.routes_watch.brief).
_EXCLUDED = NOT_NEWS | {"ransomware.live"}


def is_due(user: User, now: datetime) -> bool:
    if user.brief_hour is None or not user.is_active:
        return False
    tz = ZoneInfo(user.brief_tz)
    local = now.astimezone(tz)
    if not user.brief_hour <= local.hour < user.brief_hour + SEND_WINDOW_H:
        return False
    return user.brief_emailed_at is None or user.brief_emailed_at.astimezone(tz).date() < local.date()


def one_line(text: str | None) -> str:
    """Stored text is HTML-escaped and may hold line breaks that would fake a section."""
    line = " ".join(html.unescape(text or "").split())
    return line if len(line) <= LINE_MAX else line[: LINE_MAX - 1].rstrip() + "…"


def cve_lines(c: Cve, why: str, app_url: str | None) -> list[str]:
    score = f"CVSS {c.cvss}" if c.cvss is not None else ""
    lines = [
        " - ".join(x for x in (c.cve_id, one_line(product_label(c)), score) if x),
        why and f"  {why}",
        c.summary and f"  {one_line(c.summary)}",
        app_url and f"  {app_url}/threats/{c.cve_id}",
    ]
    return [*(x for x in lines if x), ""]


def _reason(r: dict, c: Cve) -> str:
    return {
        "kev_added": f"added to {r['source']}",
        "poc_published": f"public exploit ({r['source']})",
        "epss_crossed": "exploitation now rated likely (EPSS)",
        "scored": f"rated {c.cvss} (CVSS)",
    }[r["kind"]]


def render(data: dict, app_url: str | None) -> tuple[str, str] | None:
    """(subject, body), or None when nothing changed. Deadlines alone do not count: they repeat all week."""
    sections = data["sections"]
    mine, exploited = sections["vendors"]["total"], sections["exploited"]["total"]
    if not (mine or exploited or sections["exploits"]["total"] or data["stories"] or data["breaches"]):
        return None
    out = [f"What changed since {data['since']:%a %d %b, %H:%M} UTC", ""]
    for name, title in (
        ("vendors", "YOUR VENDORS AND SOFTWARE"), ("exploited", "NEWLY EXPLOITED"),
        ("exploits", "NEW PUBLIC EXPLOITS"), ("due", "PATCH DEADLINES THIS WEEK"),
    ):
        s = sections[name]
        if not s["rows"]:
            continue
        shown = len(s["rows"])
        out += [f"{title} ({shown} of {s['total']})" if s["total"] > shown else f"{title} ({shown})", ""]
        for c in s["rows"]:
            # one clause per kind: two KEV catalogues are one change
            why: dict[str, str] = {}
            for r in data["reasons"][c.cve_id]:
                why.setdefault(r["kind"], _reason(r, c))
            runs = f"You run {', '.join(data['runs'][c.cve_id])}" if c.cve_id in data["runs"] else ""
            text = f"patch by {c.kev_due:%a %d %b}" if name == "due" else ", ".join(why.values())
            out += cve_lines(c, ". ".join(x for x in (text[:1].upper() + text[1:], runs) if x), app_url)
    if data["breaches"]:
        out += ["DATA BREACHES AT YOUR VENDORS (haveibeenpwned.com)", ""]
        for s in data["breaches"]:
            out += [one_line(s["title"]), f"  {s['url']}", ""]
    if data["stories"]:
        out += ["IN THE NEWS", ""]
        for s in data["stories"]:
            more = f", {s['coverage']} articles" if s["coverage"] > 1 else ""
            out += [f"{one_line(s['title'])} ({one_line(s['source'])}{more})", f"  {s['url']}", ""]
    out += ["--", "You asked CVEnom for this email. Change the time or turn it off on the Brief page"
            + (f": {app_url}/brief" if app_url else ".")]
    if mine:
        head = f"{mine} change{'s' if mine != 1 else ''} for your vendors and software"
    elif exploited:
        head = f"{exploited} newly exploited"
    else:
        head = "nothing newly exploited"
    return f"[CVEnom] Daily brief: {head}", "\n".join(out) + "\n"


def send_due(session_factory, now: datetime, send=send_text) -> dict:
    """Each user's email is claimed (and committed) before it is sent: a crash skips one, never repeats it."""
    counts = {"sent": 0, "failed": 0}
    settings = get_settings()
    if not settings.smtp_host or not settings.smtp_from_addr:
        return counts
    with session_factory() as session:
        ids = session.scalars(select(User.id).where(User.brief_hour.is_not(None), User.is_active)).all()
    for user_id in ids:
        try:
            with session_factory() as session:
                user = session.get(User, user_id, with_for_update=True, populate_existing=True)
                if user is None or not is_due(user, now):
                    continue
                to, before = user.email, user.brief_emailed_at
                message = render(build_brief(session, user, now, _EXCLUDED, email=True), settings.app_url)
                user.brief_emailed_at = now
            if message is None:
                continue
            try:
                send(to, *message)
                counts["sent"] += 1
            except SinkError as exc:
                counts["failed"] += 1
                log.warning("brief email to user %d failed: %s", user_id, exc)
                with session_factory() as session:  # give the claim back: the next run retries
                    session.execute(update(User).where(User.id == user_id, User.brief_emailed_at == now)
                                    .values(brief_emailed_at=before))
        except Exception as exc:  # one user's bad data must not cost the others their email
            counts["failed"] += 1
            log.error("brief email for user %d failed: %s", user_id, type(exc).__name__)
    return counts
