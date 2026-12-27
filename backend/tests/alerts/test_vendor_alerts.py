"""Exploited-CVE emails for followed vendors: who gets one, once, and what a failure does."""

from contextlib import contextmanager
from datetime import UTC, date, datetime, timedelta

import pytest

from cvenom.alerts import vendors
from cvenom.alerts.dispatch import dispatch_once
from cvenom.alerts.sinks import SinkError
from cvenom.config import get_settings
from cvenom.models import AlertEvent, Cve, User, WatchAlert, WatchItem

NOW = datetime(2026, 12, 22, 12, 0, tzinfo=UTC)


@pytest.fixture(autouse=True)
def smtp_env(monkeypatch):
    monkeypatch.setenv("SMTP_HOST", "mail.example.com")
    monkeypatch.setenv("SMTP_FROM_ADDR", "cvenom@example.com")
    monkeypatch.setenv("APP_URL", "https://cvenom.example.com")
    get_settings.cache_clear()
    yield
    get_settings.cache_clear()


@pytest.fixture
def factory(db_session):
    @contextmanager
    def f():
        yield db_session
        db_session.flush()
        db_session.expire_all()

    return f


def follower(db, email, vendor="citrix", product="", **kw):
    u = User(email=email, password_hash="x", role="member", **{"vendor_alerts": True, "is_active": True, **kw})
    db.add(u)
    db.flush()
    db.add(WatchItem(user_id=u.id, vendor=vendor, product=product, label=vendor.title()))
    db.flush()
    return u


def exploited(db, n, vendor="citrix", *, new=True, **kw):
    cve_id = f"CVE-2026-{n:04}"
    if new:
        db.add(Cve(cve_id=cve_id, kev=True, kev_source="cisa", vendor_keys=[vendor], **kw))
    db.add(AlertEvent(type="kev_added", cve_id=cve_id, source="kev"))
    db.flush()


def go(factory, now=NOW, fail=()):
    mails = []

    def send(to, subject, body, page):
        if to in fail:
            raise SinkError("smtp error: X")
        mails.append((to, subject, body, page))

    dispatch_once(factory, now, {})
    counts = vendors.send_alerts(factory, now, send)
    return mails, counts


def test_only_opted_in_followers_are_mailed_and_only_once(db_session, factory):
    follower(db_session, "a@example.com")
    follower(db_session, "b@example.com", product="netscaler")
    follower(db_session, "other@example.com", vendor="cisco")
    follower(db_session, "off@example.com", vendor_alerts=False)
    follower(db_session, "gone@example.com", is_active=False)
    exploited(db_session, 1, affected=["Citrix NetScaler"], summary="Flaw in\nNetScaler &lt;ADC&gt;",
              cvss=9.8, kev_due=date(2026, 12, 24))
    mails, counts = go(factory)
    assert sorted(m[0] for m in mails) == ["a@example.com", "b@example.com"] and counts["sent"] == 2
    assert mails[0][1] == "[CVEnom] Exploited: Citrix NetScaler, CVE-2026-0001"
    assert ("CVE-2026-0001 - Citrix NetScaler - CVSS 9.8\n  Added to CISA KEV, patch by Thu 24 Dec\n"
            "  Flaw in NetScaler <ADC>\n  https://cvenom.example.com/threats/CVE-2026-0001\n") in mails[0][2]
    page = mails[0][3]
    assert "<h1>Citrix NetScaler is being exploited</h1>" in page and "Flaw in NetScaler &lt;ADC&gt;" in page
    assert "Added to CISA KEV, patch by Thu 24 Dec" in page
    exploited(db_session, 1, new=False)  # the second KEV catalogue
    assert go(factory, NOW + timedelta(minutes=5))[0] == []


def test_failed_email_is_retried_with_later_news_then_given_up(db_session, factory):
    follower(db_session, "a@example.com")
    follower(db_session, "b@example.com")
    exploited(db_session, 1)
    mails, counts = go(factory, fail=("a@example.com",))
    assert [m[0] for m in mails] == ["b@example.com"] and counts == {"sent": 1, "failed": 1}
    exploited(db_session, 2)
    mails, _ = go(factory, NOW + timedelta(minutes=5), fail=("b@example.com",))
    assert [(m[0], m[1]) for m in mails] == [("a@example.com", "[CVEnom] 2 newly exploited CVEs for your vendors and software")]
    assert go(factory, NOW + timedelta(hours=7))[0] == []  # too old to be an alert
    assert db_session.query(WatchAlert).filter(WatchAlert.sent_at.is_(None)).count() == 1
