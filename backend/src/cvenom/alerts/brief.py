"""The daily brief as an email, sent at each user's chosen local hour."""

from __future__ import annotations

import logging
from datetime import datetime
from itertools import groupby
from zoneinfo import ZoneInfo

from sqlalchemy import select, update

from cvenom.alerts import template
from cvenom.alerts.email import send_mail
from cvenom.alerts.sinks import SinkError
from cvenom.alerts.template import one_line, product_name
from cvenom.config import get_settings
from cvenom.models import Cve, User
from cvenom.schemas import NOT_NEWS
from cvenom.watch import build_brief

log = logging.getLogger(__name__)

# A failed or late email is retried for this long after the chosen hour, then waits for tomorrow's,
# which covers the missed day as well.
SEND_WINDOW_H = 3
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


def cve_lines(c: Cve, why: str, app_url: str | None, *, summary: bool = True) -> list[str]:
    score = f"CVSS {c.cvss}" if c.cvss is not None else ""
    lines = [
        " - ".join(x for x in (c.cve_id, product_name(c), score) if x),
        why and f"  {why}",
        c.summary and (summary or not product_name(c)) and f"  {one_line(c.summary)}",
        app_url and f"  {app_url}/threats/{c.cve_id}",
    ]
    return [*(x for x in lines if x), ""]


def _reason(r: dict, c: Cve) -> str:
    return {
        "kev_added": f"added to {r['source']}",
        "poc_published": f"public exploit ({r['source']})",
        "epss_crossed": "exploitation now rated likely (EPSS)",
        "scored": f"rated {c.cvss} (CVSS)",
        "patched": "fix now available",
    }[r["kind"]]


def render(data: dict, app_url: str | None, today: datetime) -> tuple[str, str, str] | None:
    """(subject, text, html), or None when nothing changed. Deadlines alone do not count: they repeat all week."""
    sections = data["sections"]
    followed, mine, exploited = (sections[k]["total"] for k in ("followed", "vendors", "exploited"))
    if not (followed or mine or exploited or sections["exploits"]["total"] or data["stories"] or data["breaches"]):
        return None
    since = f"What changed since {data['since']:%a %d %b, %H:%M} UTC"
    out = [since, ""]
    # Descriptions only for the user's own CVEs, vendors and software: the rest link to theirs.
    counts = [f"{n} {what}" for n, what in (
        (exploited, "newly exploited"), (sections["exploits"]["total"], "new public exploits"),
        (sections["due"]["total"], "patch deadlines this week")) if n]
    page = [f"<p>{since}{': ' + ', '.join(counts) if counts else ''}.</p>"]
    for name, title in (
        ("followed", "CVEs you follow"), ("vendors", "Your vendors and software"), ("exploited", "Newly exploited"),
        ("exploits", "New public exploits"), ("due", "Patch deadlines this week"),
    ):
        s = sections[name]
        if not s["rows"]:
            continue
        shown = len(s["rows"])
        note = f"{shown} of {s['total']}" if s["total"] > shown else f"{shown}"
        out += [f"{title.upper()} ({note})", ""]
        rows: list[str] = []
        for c in s["rows"]:
            # one clause per kind: two KEV catalogues are one change
            why: dict[str, str] = {}
            for r in data["reasons"][c.cve_id]:
                why.setdefault(r["kind"], _reason(r, c))
            runs = f"You run {', '.join(data['runs'][c.cve_id])}" if c.cve_id in data["runs"] else ""
            text = f"patch by {c.kev_due:%a %d %b}" if name == "due" else ", ".join(why.values())
            text = text[:1].upper() + text[1:]
            own = name in ("followed", "vendors")
            out += cve_lines(c, ". ".join(x for x in (text, runs) if x), app_url, summary=own)
            shown_why = runs if name == "due" else ". ".join(x for x in (text, runs) if x)
            rows.append(template.cve_row(c, shown_why, app_url, summary=own))
        if name == "due":  # one heading per date, in the query's date order
            page.append(template.section(title, "".join(
                f"<h3>Patch by {day:%a %d %b}</h3>{template.table(r for _, r in group)}"
                for day, group in groupby(zip(s["rows"], rows, strict=True), key=lambda x: x[0].kev_due)), note))
        else:
            page.append(template.section(title, template.table(rows), note))
    if data["breaches"]:
        out += ["DATA BREACHES AT YOUR VENDORS (haveibeenpwned.com)", ""]
        for s in data["breaches"]:
            out += [one_line(s["title"]), f"  {s['url']}", ""]
        page.append(template.section("Data breaches at your vendors", template.table(
            template.story_row(s, "haveibeenpwned.com") for s in data["breaches"])))
    if data["stories"]:
        out += ["IN THE NEWS", ""]
        news = []
        for s in data["stories"]:
            more = f", {s['coverage']} articles" if s["coverage"] > 1 else ""
            source = f"{one_line(s['source'])}{more}"
            out += [f"{one_line(s['title'])} ({source})", f"  {s['url']}", ""]
            news.append(template.story_row(s, source))
        page.append(template.section("In the news", template.table(news)))
    out += ["--", "You asked CVEnom for this email. Change the time or turn it off on the Brief page"
            + (f": {app_url}/brief" if app_url else ".")]
    if followed or mine:
        what = "the CVEs you follow" if not mine else "your vendors and software" if not followed else "what you follow"
        n = followed + mine
        head = f"{n} change{'s' if n != 1 else ''} for {what}"
    elif exploited:
        head = f"{exploited} newly exploited"
    else:
        head = "nothing newly exploited"
    if app_url:
        page.append(template.button("Open the brief", f"{app_url}/brief"))
    change = "Change the time or turn it off on the Brief page"
    footer = f"You asked CVEnom for this email. {template.link(change, f'{app_url}/brief') if app_url else change}."
    return (f"[CVEnom] Daily brief: {head}", "\n".join(out) + "\n",
            template.page("Daily brief", today, head[:1].upper() + head[1:], "".join(page), footer))


def send_due(session_factory, now: datetime, send=send_mail) -> dict:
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
                message = render(build_brief(session, user, now, _EXCLUDED, email=True), settings.app_url,
                                 now.astimezone(ZoneInfo(user.brief_tz)))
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
