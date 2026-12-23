from datetime import UTC, datetime, timedelta

from cvenom.incidents import Coverage, words

T = datetime(2026, 12, 10, tzinfo=UTC)
# Real headlines, December 2026.
NEWS = [
    ("SecurityWeek", "Hack of FBI Jobs Portal Compromised Personal Information on at Least 100,000 People, Lawmaker Says"),
    ("DataBreaches.net", "At Least 100,000 Were Compromised in Recent Hack of F.B.I., Lawmaker Says"),
    ("BleepingComputer", "Nestlé confirms cyberattack impacting customer, partner data"),
    ("SecurityWeek", "Nestle Confirms Hackers Accessed Employee and Consumer Data",
     "The Swiss food giant confirms a cyberattack on customer and partner data."),
    ("The Hacker News", "TeamViewer Warns of Critical CVSS 10.0 Flaw That Could Allow Remote Code Execution"),
    ("BleepingComputer", "Critical Python fastcore flaw unpatched 5 months after disclosure"),
    ("SANS ISC", "ISC Stormcast For Monday, December 7th, 2026"),
    ("SANS ISC", "ISC Stormcast For Tuesday, December 8th, 2026"),
    ("SecurityWeek", "Xage Security Raises $65 Million to Expand Zero Trust Platform"),
    ("Tenable Research", "Log4Shell 5 years later: What we learned, and what we’re still getting wrong"),
    ("Have I Been Pwned", "Nestlé data breach: 1,048,287 accounts"),
]


def story(source, title, summary="", cves=(), published=T):
    return {"summary": summary, "source": source, "title": title, "cve_ids": list(cves), "published": published}


def test_groups_real_headlines_by_incident():
    cov = Coverage([story(*n) for n in NEWS])
    pairs = {frozenset((i, j)) for i in range(len(NEWS)) for j in cov.around(i)}
    assert pairs == {frozenset(p) for p in ((0, 1), (2, 3), (2, 10))}
    assert sum(len(rest) + 1 for _, rest in cov.groups()) == len(NEWS)  # nothing lost or repeated


def test_shared_cve_joins_but_a_roundup_does_not():
    many = [f"CVE-2026-{n}" for n in range(1000, 1009)]
    cov = Coverage([story("A", "one", cves=many[:1]), story("A", "two", cves=many[:2]), story("B", "Patch Tuesday", cves=many)])
    assert cov.around(0) == [1] and cov.around(2) == []


def test_old_look_alikes_stay_apart():
    a, b = NEWS[0], NEWS[1]
    assert Coverage([story(*a), story(*b, published=T - timedelta(days=30))]).around(0) == []


def test_words_fold_accents_and_initials():
    assert words("Nestlé, F.B.I. &amp; hackers") == {"nestle", "fbi", "hacker"}
