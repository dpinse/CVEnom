"""Email to users when a CVE of a vendor they follow becomes known as exploited."""

from __future__ import annotations

import logging
from datetime import datetime, timedelta

from sqlalchemy import select, update
from sqlalchemy.dialects.postgresql import insert

from cvenom.alerts import template
from cvenom.alerts.brief import cve_lines
from cvenom.alerts.email import send_mail
from cvenom.alerts.sinks import SinkError
from cvenom.config import get_settings
from cvenom.models import Cve, User, WatchAlert
from cvenom.watch import user_concerns

log = logging.getLogger(__name__)

# An unsent alert is retried on every run for this long; the brief still shows the CVE after that.
RETRY_FOR = timedelta(hours=6)


def queue_alerts(session, cve_ids: list[str], now: datetime) -> None:
    """One row per user and CVE, ever: a second KEV catalogue listing the CVE is not a second alert."""
    if not cve_ids:
        return
    for user in session.scalars(select(User).where(User.vendor_alerts, User.is_active)).all():
        hits = session.scalars(
            select(Cve.cve_id).where(Cve.cve_id.in_(cve_ids), user_concerns(session, user, cve_ids))
        ).all()
        if hits:
            session.execute(
                insert(WatchAlert).values([{"user_id": user.id, "cve_id": c, "created_at": now} for c in hits])
                .on_conflict_do_nothing()
            )


def render(cves: list[Cve], app_url: str | None, now: datetime) -> tuple[str, str, str]:
    name = template.product_name(cves[0])
    if len(cves) == 1:
        subject = f"[CVEnom] Exploited: {name or 'a product you use'}, {cves[0].cve_id}"
        heading = f"{name or cves[0].cve_id} is being exploited"
    else:
        heading = f"{len(cves)} newly exploited CVEs for your vendors and software"
        subject = f"[CVEnom] {heading}"
    out = ["Known to be exploited, for vendors you follow or software you run:", ""]
    rows = []
    for c in cves:
        why = "Added to CISA KEV" if c.kev_source == "cisa" else "Added to VulnCheck KEV"
        if c.kev_due:
            why += f", patch by {c.kev_due:%a %d %b}"
        out += cve_lines(c, why, app_url)
        rows.append(template.cve_row(c, why, app_url))
    out += ["--", "You asked CVEnom for this email. Turn it off on the Watchlist page"
            + (f": {app_url}/watchlist" if app_url else ".")]
    see = template.button("See what to do", template.cve_url(cves[0], app_url)) if app_url and len(cves) == 1 else ""
    off = template.link("Turn it off on the Watchlist page", f"{app_url}/watchlist") if app_url \
        else "Turn it off on the Watchlist page"
    page = template.page(
        "Exploited alert", now, heading,
        f"<p>Known to be exploited, for vendors you follow or software you run.</p>{template.table(rows)}{see}",
        f"You asked CVEnom for this email. {off}.")
    return subject, "\n".join(out) + "\n", page


def send_alerts(session_factory, now: datetime, send=send_mail) -> dict:
    """One email per user for everything waiting, claimed (and committed) before it is sent."""
    counts = {"sent": 0, "failed": 0}
    settings = get_settings()
    if not settings.smtp_host or not settings.smtp_from_addr:
        return counts
    waiting = (WatchAlert.sent_at.is_(None), WatchAlert.created_at >= now - RETRY_FOR)
    with session_factory() as session:
        users = session.execute(
            select(User.id, User.email).where(
                User.vendor_alerts, User.is_active, User.id.in_(select(WatchAlert.user_id).where(*waiting)))
        ).all()
    for user_id, to in users:
        try:
            with session_factory() as session:
                ids = session.scalars(
                    update(WatchAlert).where(WatchAlert.user_id == user_id, *waiting)
                    .values(sent_at=now).returning(WatchAlert.cve_id)
                ).all()
                cves = session.scalars(select(Cve).where(Cve.cve_id.in_(ids)).order_by(Cve.cve_id.desc())).all()
                message = render(cves, settings.app_url, now) if cves else None
            if message is None:
                continue
            try:
                send(to, *message)
                counts["sent"] += 1
            except SinkError as exc:
                counts["failed"] += 1
                log.warning("vendor alert to user %d failed: %s", user_id, exc)
                with session_factory() as session:  # give the claim back: the next run retries
                    session.execute(update(WatchAlert).where(
                        WatchAlert.user_id == user_id, WatchAlert.sent_at == now).values(sent_at=None))
        except Exception as exc:  # one user's bad data must not cost the others their alert
            counts["failed"] += 1
            log.error("vendor alert for user %d failed: %s", user_id, type(exc).__name__)
    return counts
