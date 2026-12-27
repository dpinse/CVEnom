"""Daily brief email: when it is due, what it says, and that it never repeats."""

from contextlib import contextmanager
from datetime import UTC, date, datetime, timedelta

import pytest

from cvenom.alerts import brief
from cvenom.alerts.sinks import SinkError
from cvenom.config import get_settings
from cvenom.models import Cve, CveEvent, FollowedCve, User, WatchItem

NOON = datetime(2026, 12, 22, 12, 5, tzinfo=UTC)  # 07:05 in Toronto


@pytest.fixture(autouse=True)
def smtp_env(monkeypatch):
    monkeypatch.setenv("SMTP_HOST", "mail.example.com")
    monkeypatch.setenv("SMTP_FROM_ADDR", "cvenom@example.com")
    monkeypatch.setenv("APP_URL", "https://cvenom.example.com/")
    get_settings.cache_clear()
    yield
    get_settings.cache_clear()


def user(db, email="u@example.com", **kw):
    kw = {"brief_hour": 7, "brief_tz": "America/Toronto", "is_active": True, **kw}
    u = User(email=email, password_hash="x", role="member", **kw)
    db.add(u)
    db.flush()
    return u


def kev(db, n, learned, **kw):
    c = Cve(cve_id=f"CVE-2026-{n:04}", published=learned, kev=True, kev_added=learned.date(), **kw)
    db.add(c)
    db.flush()
    for source in ("CISA KEV", "VulnCheck KEV"):
        db.add(CveEvent(cve_id=c.cve_id, kind="kev_added", source=source, occurred_at=learned, created_at=learned))
    db.flush()
    return c


@pytest.fixture
def run(db_session):
    @contextmanager
    def factory():
        yield db_session
        db_session.flush()  # stands in for session_scope's commit

    def go(now=NOON, fail=False):
        mails = []

        def send(*mail):
            if fail:
                raise SinkError("smtp error: X")
            mails.append(mail)

        counts = brief.send_due(factory, now, send)
        db_session.expire_all()
        return mails, counts

    return go


@pytest.mark.parametrize("now,last,due", [
    (NOON, None, True),
    (NOON - timedelta(hours=1), None, False),  # 06:05 local
    (NOON + timedelta(hours=2), None, True),
    (NOON + timedelta(hours=3), None, False),  # too late for a morning email
    (NOON, NOON - timedelta(minutes=4), False),  # already sent today
    (NOON, NOON - timedelta(hours=8), True),  # 23:05 local: same UTC day, but yesterday for the user
])
def test_due_in_the_users_own_day(now, last, due):
    u = User(brief_hour=7, brief_tz="America/Toronto", is_active=True, brief_emailed_at=last)
    assert brief.is_due(u, now) is due


def test_email_leads_with_followed_vendors_and_is_sent_once(db_session, run):
    u = user(db_session)
    db_session.add(WatchItem(user_id=u.id, vendor="citrix", label="Citrix"))
    hour = NOON - timedelta(hours=1)
    kev(db_session, 1, hour, cvss=9.8, vendor_keys=["citrix"], affected=["Citrix NetScaler"],
        summary="a &lt;b&gt;\n\nNEWLY EXPLOITED", kev_due=date(2026, 12, 24))
    kev(db_session, 2, hour, vendor_keys=["cisco"])
    [(to, subject, body, page)], counts = run()
    assert (to, counts) == ("u@example.com", {"sent": 1, "failed": 0})
    assert subject == "[CVEnom] Daily brief: 1 change for your vendors and software"
    assert "CVE-2026-0001 - Citrix NetScaler - CVSS 9.8\n  Added to CISA KEV, rated 9.8 (CVSS)\n  a <b> NEWLY EXPLOITED\n" in body
    assert "https://cvenom.example.com/threats/CVE-2026-0001\n" in body
    assert body.index("YOUR VENDORS AND SOFTWARE (1)") < body.index("NEWLY EXPLOITED (1)") < body.index("CVE-2026-0002")
    # the page: stored text is escaped exactly once, deadlines sit under their date
    assert "a &lt;b&gt; NEWLY EXPLOITED" in page and "<b> NEWLY" not in page
    assert "<h3>Patch by Thu 24 Dec</h3>" in page and "Tue 22 Dec 2026" in page
    assert page.count('href="https://cvenom.example.com/threats/CVE-2026-0001"') == 2
    assert run(NOON + timedelta(minutes=10))[0] == []
    # reading the brief on the site is separate, and tomorrow's email does not repeat today's
    assert u.brief_seen_at is None
    kev(db_session, 3, NOON + timedelta(hours=5))
    [(_, _, body, _)], _ = run(NOON + timedelta(days=1))
    assert "CVE-2026-0003" in body and "CVE-2026-0002" not in body


def test_a_fix_for_a_followed_cve_is_enough_for_an_email(db_session, run):
    u = user(db_session)
    db_session.add(Cve(cve_id="CVE-2026-0001", published=NOON - timedelta(days=90), affected=["Citrix NetScaler"],
                       patched_at=NOON - timedelta(hours=1)))
    db_session.add(FollowedCve(user_id=u.id, cve_id="CVE-2026-0001"))
    db_session.flush()
    [(_, subject, body, page)], _ = run()
    assert subject == "[CVEnom] Daily brief: 1 change for the CVEs you follow"
    assert "CVES YOU FOLLOW (1)" in body and "  Fix now available\n" in body
    assert "CVEs you follow" in page and "Fix now available" in page


def test_failure_is_retried_and_other_users_still_get_theirs(db_session, run):
    kev(db_session, 1, NOON - timedelta(hours=1))
    broken = user(db_session, "a@example.com", brief_tz="Not/AZone")
    u = user(db_session)
    assert run(fail=True) == ([], {"sent": 0, "failed": 2})
    assert u.brief_emailed_at is None
    mails, counts = run()
    assert [m[0] for m in mails] == ["u@example.com"] and counts["failed"] == 1
    assert broken.brief_emailed_at is None


def test_nobody_is_mailed_without_consent_news_or_smtp(db_session, run, monkeypatch):
    user(db_session)
    assert run() == ([], {"sent": 0, "failed": 0})  # nothing changed
    kev(db_session, 1, NOON - timedelta(hours=1))
    user(db_session, "off@example.com", brief_hour=None)
    user(db_session, "gone@example.com", is_active=False)
    assert run()[0] == []  # u@ was already handled today
    user(db_session, "new@example.com")
    monkeypatch.delenv("SMTP_HOST")
    get_settings.cache_clear()
    assert run()[0] == []


@pytest.mark.parametrize("stored,shown", [
    ("XWiki XWiki Platform", "XWiki Platform"), ("Six Apart Six Apart Movable", "Six Apart Movable"),
    ("Adobe experience_manager", "Adobe experience manager"), ("forgejo forgejo", "forgejo"), ("Citrix", "Citrix"),
])
def test_product_name_drops_a_repeated_vendor(stored, shown):
    from cvenom.alerts.template import product_name
    assert product_name(Cve(cve_id="CVE-2026-0001", affected=[stored])) == shown


def test_descriptions_are_only_for_your_own_and_a_full_brief_stays_small(db_session, run):
    user(db_session)
    for n in range(1, 30):
        kev(db_session, n, NOON - timedelta(hours=1), cvss=9.8, affected=["Acme Widget"], summary="long " * 60,
            kev_due=date(2026, 12, 24))
    kev(db_session, 30, NOON - timedelta(hours=1), cvss=10.0, summary="what it is")
    [(_, _, body, page)], _ = run()
    assert "long long" not in page and "long long" not in body
    assert "what it is" in page  # no product name: the description is all there is
    assert len(page.encode()) < 20_000  # Gmail clips at 102 KB
