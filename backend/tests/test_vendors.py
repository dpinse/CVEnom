from cvenom.db import upsert_cve
from cvenom.schemas import NormalizedCve
from cvenom.vendors import derive_keys, keys_for, label_from, merge_keys

MSRC = {"url": "https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-1", "tags": []}


def test_kev_and_nvd_spellings_share_a_key():
    assert keys_for("Palo Alto Networks", "PAN-OS") == ["paloaltonetworks", "paloaltonetworks:pan os"]
    assert keys_for("paloaltonetworks", "pan-os") == keys_for("Palo Alto Networks", "PAN-OS")
    assert keys_for("Hewlett Packard Enterprise (HPE)")[0] == keys_for("hpe")[0]
    assert keys_for("AT&amp;T") == ["att"]
    assert keys_for(None, "x") == keys_for("--") == []


def test_advisory_links_only_fill_in_for_missing_nvd_products():
    assert derive_keys([], [MSRC]) == {"microsoft"}
    nvd = [{"vendor": "citrix", "product": "netscaler", "source": "NVD"}]
    assert derive_keys(nvd, [MSRC]) == {"citrix", "citrix:netscaler"}
    # a lookalike host or a site that writes about everyone's products names no vendor
    assert derive_keys(None, [{"url": "https://notmsrc.microsoft.com.evil.test/x"},
                              {"url": "https://github.com/microsoft/x"}, {"url": "https://["}]) == set()


def test_cap_drops_products_before_vendors():
    keys = merge_keys([f"a:p{i}" for i in range(200)], ["zyxel"])
    assert len(keys) == 100 and "zyxel" in keys


def test_label_is_the_shortest_matching_name():
    names = ["Palo Alto Networks PAN-OS", "Palo Alto Networks Expedition"]
    assert label_from("paloaltonetworks", names) == "Palo Alto Networks"
    assert label_from("cisco", names) is None


def test_upsert_keeps_kev_keys_and_stamps_the_first_score(db_session):
    row = upsert_cve(db_session, NormalizedCve(cve_id="CVE-2026-0001", vendor_keys=keys_for("Citrix", "NetScaler")))
    assert row.scored_at is None
    upsert_cve(db_session, NormalizedCve(
        cve_id="CVE-2026-0001", cvss=9.1,
        affected_versions=[{"vendor": "citrix", "product": "gateway", "source": "NVD"}]))
    assert row.vendor_keys == ["citrix", "citrix:gateway", "citrix:netscaler"]
    first = row.scored_at
    assert first is not None
    upsert_cve(db_session, NormalizedCve(cve_id="CVE-2026-0001", cvss=9.8))
    assert row.scored_at == first
