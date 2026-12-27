"""Email sink (aiosmtplib): HTML with a plain-text alternative. Content comes from the Cve/AlertRule rows only."""

from __future__ import annotations

import asyncio
import html
import re
from datetime import UTC, datetime
from email.message import EmailMessage
from email.policy import SMTP
from email.utils import getaddresses

import aiosmtplib

from cvenom.alerts import template
from cvenom.alerts.sinks import SinkError, SinkNotConfigured, clean_summary
from cvenom.config import get_settings
from cvenom.models import AlertDelivery, AlertRecipient, AlertRule, Cve

SUBJECT_MAX = 200
SEND_TIMEOUT_S = 30  # overall bound (connect + TLS + auth + DATA)
_HEADER_BAD = re.compile(r"[\x00-\x1f\x7f\x85  ]")


def _na(value) -> str:
    return "n/a" if value is None else str(value)


async def deliver(st, to: str | None, subject: str, body: str, body_html: str) -> None:
    """One message to exactly one address."""
    if not st.smtp_host or not st.smtp_from_addr or not to:
        raise SinkNotConfigured("smtp not configured")
    # Exactly one plain address: never let a stored value fan out to others.
    addr = to.strip()
    parsed = getaddresses([to])
    if len(parsed) != 1 or parsed[0][1] != addr or "@" not in addr:
        raise SinkError("smtp error: invalid recipient")
    try:
        msg = EmailMessage(policy=SMTP)
        msg["Subject"] = _HEADER_BAD.sub("", subject)[:SUBJECT_MAX]
        msg["From"] = st.smtp_from_addr
        msg["To"] = addr
        msg.set_content(body)
        msg.add_alternative(body_html, subtype="html")
        msg.get_payload()[1].add_related(
            template.LOGO_PNG, "image", "png", cid=f"<{template.LOGO_CID}>", disposition="inline")
        kwargs: dict = {"hostname": st.smtp_host, "port": st.smtp_port, "timeout": 15}
        if st.smtp_port == 465:
            kwargs["use_tls"] = True
        else:
            kwargs["start_tls"] = st.smtp_starttls
        if st.smtp_username:
            kwargs["username"] = st.smtp_username
        if st.smtp_password is not None:
            kwargs["password"] = st.smtp_password.get_secret_value()
        await aiosmtplib.send(msg, recipients=[addr], **kwargs)
    except Exception as exc:
        # Never include str(exc): SMTP errors can echo usernames and server banners.
        raise SinkError(f"smtp error: {type(exc).__name__}") from None


def send_mail(to: str, subject: str, body: str, body_html: str, settings=None) -> None:
    """Blocking ``deliver`` within the overall time bound; raises SinkError only."""
    try:
        asyncio.run(asyncio.wait_for(deliver(settings or get_settings(), to, subject, body, body_html), SEND_TIMEOUT_S))
    except SinkError:
        raise
    except Exception as exc:
        raise SinkError(f"smtp error: {type(exc).__name__}") from None


class EmailSink:
    def __init__(self, settings=None):
        self._settings = settings

    def _cfg(self):
        return self._settings if self._settings is not None else get_settings()

    def send(self, delivery: AlertDelivery, cve: Cve, rule: AlertRule,
             recipient: AlertRecipient) -> None:
        is_test = getattr(delivery, "is_test", False)
        test = " TEST" if is_test else ""
        app_url = getattr(self._cfg(), "app_url", None)
        kev_added = cve.kev_added.isoformat() if cve.kev_added else "n/a"
        body = "\n".join([
            f"CVE: {cve.cve_id}",
            f"Rule: {rule.name}",
            f"CVSS: {_na(cve.cvss)}",
            f"EPSS percentile: {_na(cve.epss_percentile)}",
            f"KEV source: {_na(cve.kev_source)}",
            f"Added to KEV: {kev_added}",
            "",
            clean_summary(cve.summary),
            "",
            f"https://nvd.nist.gov/vuln/detail/{cve.cve_id}",
            "",
        ])
        epss = f"Higher than {cve.epss_percentile:.0%} of CVEs" if cve.epss_percentile is not None else "n/a"
        cvss = f"{cve.cvss} {template.severity(cve.cvss)[1]}" if cve.cvss is not None else "n/a"
        facts = template.table(template.fact_row(*f) for f in (
            ("CVE", cve.cve_id), ("CVSS", cvss), ("EPSS", epss),
            ("KEV source", _na(cve.kev_source)), ("Added to KEV", kev_added)))
        heading = ("Test alert: email delivery works" if is_test
                   else f"{template.product_name(cve) or cve.cve_id} is being exploited")
        see = "" if is_test else template.button(
            "See what to do" if app_url else "Read it on NVD", template.cve_url(cve, app_url))
        page = template.page(
            "Test alert" if is_test else "Exploited alert", datetime.now(UTC), heading,
            f'<p class="n">{html.escape(template.one_line(cve.summary))}</p>{facts}{see}',
            f"Sent by the CVEnom alert rule “{html.escape(rule.name)}”.")
        send_mail(recipient.email, f"[CVEnom{test}] {cve.cve_id} exploited in the wild", body, page, self._cfg())
