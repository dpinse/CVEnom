"""The email that carries an invite link."""

from __future__ import annotations

import html
from datetime import datetime

from cvenom.alerts import template


def render(
    token: str, inviter: str, role: str, now: datetime, expires_at: datetime, app_url: str
) -> tuple[str, str, str]:
    """(subject, text, html)."""
    url = f"{app_url}/invite#{token}"  # fragment: never sent to the server, so never in an access log
    heading = "You're invited to CVEnom"
    what = "CVEnom tracks which software vulnerabilities are being exploited, and which ones affect what you run."
    steps = "Choose a password, then add CVEnom to an authenticator app. The link works once."
    ignore = "Not expecting this? Ignore this email: no account exists until someone opens the link and sets a password."
    facts = (("Invited by", inviter), ("Role", role.capitalize()), ("Link expires", f"{expires_at:%a %d %b, %H:%M} UTC"))
    text = "\n".join([heading, "", what, "", *(f"{k}: {v}" for k, v in facts), "", steps, "", url, "", "--", ignore, ""])
    body = (
        f'<p class="n">{what}</p>{template.table(template.fact_row(*f) for f in facts)}'
        f'{template.button("Accept the invite", url)}<p>{html.escape(steps)}</p>'
    )
    return f"[CVEnom] {heading}", text, template.page("Invite", now, heading, body, html.escape(ignore))
