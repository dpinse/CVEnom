import json

import pytest

from cvenom.collectors import nuclei
from cvenom.collectors.nuclei import NucleiCollector, parse_index
from cvenom.db import upsert_cve
from cvenom.schemas import NormalizedCve

URL = "https://github.com/projectdiscovery/nuclei-templates/blob/main/http/cves/2021/CVE-2021-44228.yaml"


def _line(cve="CVE-2021-44228", path="http/cves/2021/CVE-2021-44228.yaml"):
    return json.dumps({"ID": cve, "Info": {}, "file_path": path})


def _raw(*lines):
    return "\n".join(lines).encode()


def test_parse_keeps_good_lines_only():
    got = parse_index("\n".join([
        _line(), "not json", "[]", '{"ID": "CVE-2021-1111"}', _line("nope"), _line("CVE-2021-2222", 7),
        _line("CVE-2021-3333", "http/../../../evil/x.yaml"), _line("CVE-2021-4444", "http/x.yaml?a=b"),
    ]))
    assert {c: v.nuclei_url for c, v in got.items()} == {"CVE-2021-44228": URL}


def test_first_run_is_silent_then_only_new_templates_get_an_event(monkeypatch):
    monkeypatch.setattr(nuclei, "MIN_CVES", 1)
    c = NucleiCollector()
    first = c.normalize(_raw(_line()))
    assert len(first.cves) == 1 and first.cve_events == []
    second = c.normalize(_raw(_line(), _line("CVE-2026-0001", "http/cves/2026/CVE-2026-0001.yaml")))
    assert [(e.cve_id, e.kind, e.source) for e in second.cve_events] == [
        ("CVE-2026-0001", "detection", "Nuclei templates")]


def test_truncated_file_fails_the_run():
    with pytest.raises(ValueError, match="only 1 CVEs"):
        NucleiCollector(state={}).normalize(_raw(_line()))


def test_link_is_stored_and_survives_other_sources(db_session):
    upsert_cve(db_session, NormalizedCve(cve_id="CVE-2021-44228", nuclei_url=URL))
    assert upsert_cve(db_session, NormalizedCve(cve_id="CVE-2021-44228", epss=0.9)).nuclei_url == URL
