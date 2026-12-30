"""Vendor keys: which vendors (and products) a CVE affects, in one spelling for every source.

``cve.vendor_keys`` holds "vendor" and "vendor:product" entries. KEV names the vendor directly and NVD
does through its CPEs, but NVD adds those days or weeks after publication, so until then the vendor
is taken from its own advisory links.
"""

from __future__ import annotations

import html
import re
from collections import Counter
from collections.abc import Iterable
from urllib.parse import urlsplit

from sqlalchemy import and_, func, or_, select

from cvenom.models import Cve

MAX_KEYS = 100
MAX_KEY_LEN = 128
_SEP = re.compile(r"[\W_]+")

# KEV's name -> NVD's, where they differ by more than case and punctuation.
_ALIASES = {
    "android": "google",
    "hewlettpackardenterprise": "hpe",
    "hewlettpackardenterprisehpe": "hpe",
    "meta": "facebook",
    "metaplatforms": "facebook",
    "ubiquiti": "ui",
    "zoho": "zohocorp",
}

# Advisory host (or a parent domain) -> vendor, product. Only hosts where a vendor writes about its own
# products: news sites, GitHub, VulDB, Patchstack etc. say nothing about whose product it is.
_HOSTS: dict[str, tuple[str, str | None]] = {
    "adobe.com": ("adobe", None),
    "apache.org": ("apache", None),
    "arista.com": ("arista", None),
    "arubanetworks.com": ("arubanetworks", None),
    "atlassian.com": ("atlassian", None),
    "chromereleases.googleblog.com": ("google", "chrome"),
    "cisco.com": ("cisco", None),
    "citrix.com": ("citrix", None),
    "dell.com": ("dell", None),
    "dlink.com": ("dlink", None),
    "docs.gitlab.com": ("gitlab", None),
    "drupal.org": ("drupal", None),
    "f5.com": ("f5", None),
    "fortiguard.com": ("fortinet", None),
    "fortiguard.fortinet.com": ("fortinet", None),
    "git.kernel.org": ("linux", "linux kernel"),
    "grafana.com": ("grafana", None),
    "hikvision.com": ("hikvision", None),
    "hitachi.com": ("hitachi", None),
    "huawei.com": ("huawei", None),
    "ibm.com": ("ibm", None),
    "ivanti.com": ("ivanti", None),
    "jira.mongodb.org": ("mongodb", None),
    "juniper.net": ("juniper", None),
    "lenovo.com": ("lenovo", None),
    "me.sap.com": ("sap", None),
    "mediatek.com": ("mediatek", None),
    "mozilla.org": ("mozilla", None),
    "msrc.microsoft.com": ("microsoft", None),
    "oracle.com": ("oracle", None),
    "psirt.watchguard.com": ("watchguard", None),
    "qnap.com": ("qnap", None),
    "qualcomm.com": ("qualcomm", None),
    "redhat.com": ("redhat", None),
    "security.paloaltonetworks.com": ("paloaltonetworks", None),
    "cert-portal.siemens.com": ("siemens", None),
    "solarwinds.com": ("solarwinds", None),
    "sonicwall.com": ("sonicwall", None),
    "source.android.com": ("google", "android"),
    "splunk.com": ("splunk", None),
    "spring.io": ("vmware", "spring"),
    "support.apple.com": ("apple", None),
    "support.broadcom.com": ("broadcom", None),
    "support.hp.com": ("hp", None),
    "support.hpe.com": ("hpe", None),
    "synology.com": ("synology", None),
    "trendmicro.com": ("trendmicro", None),
    "url.sap": ("sap", None),
    "veeam.com": ("veeam", None),
    "zyxel.com": ("zyxel", None),
}


def vendor_key(name: str) -> str:
    """ "Palo Alto Networks" and NVD's "paloaltonetworks" -> "paloaltonetworks"."""
    key = _SEP.sub("", html.unescape(name).casefold())[:MAX_KEY_LEN]
    return _ALIASES.get(key, key)


def product_key(name: str) -> str:
    """Words kept apart ("PAN-OS" -> "pan os"), so a product can match from any word start."""
    return _SEP.sub(" ", html.unescape(name).casefold()).strip()[:MAX_KEY_LEN].strip()


def keys_for(vendor: object, product: object = None) -> list[str]:
    if not isinstance(vendor, str) or not (v := vendor_key(vendor)):
        return []
    p = product_key(product) if isinstance(product, str) else ""
    return [v, f"{v}:{p}"] if p else [v]


# One spelling per package ecosystem across OSV, GitHub and package URLs.
_ECOSYSTEMS = {
    "cargo": "cratesio", "composer": "packagist", "gem": "rubygems", "golang": "go", "pip": "pypi", "rust": "cratesio",
}


def ecosystem_key(name: str) -> str:
    key = vendor_key(name)
    return _ECOSYSTEMS.get(key, key)


def version_entry_key(entry: dict) -> str | None:
    """The "vendor:product" (or "ecosystem:package") an affected version entry is about."""
    vendor, ecosystem, product = entry.get("vendor"), entry.get("ecosystem"), entry.get("product")
    if not isinstance(product, str) or not (p := product_key(product)):
        return None
    owner = vendor_key(vendor) if isinstance(vendor, str) else ecosystem_key(ecosystem) if isinstance(ecosystem, str) else ""
    return f"{owner}:{p}" if owner else None


def _host_keys(url: object) -> list[str]:
    try:
        host = (urlsplit(html.unescape(str(url))).hostname or "").lower()
    except ValueError:
        return []
    while "." in host:
        if host in _HOSTS:
            return keys_for(*_HOSTS[host])
        host = host.partition(".")[2]
    return []


def derive_keys(affected_versions: Iterable | None, references: Iterable | None) -> set[str]:
    """Keys from NVD's product entries or, while NVD has not listed any, from the vendor's own advisory links."""
    out: set[str] = set()
    listed = False
    packages: set[str] = set()  # no bare "npm": an ecosystem is not a vendor to follow
    for v in affected_versions or []:
        if isinstance(v, dict):
            keys = keys_for(v.get("vendor"), v.get("product"))
            out.update(keys)
            # A publisher's spelling ("SAP_SE") can miss the vendor key its advisory link gives.
            listed = listed or (bool(keys) and v.get("source") != "CNA")
            if not v.get("vendor") and (key := version_entry_key(v)):
                packages.add(key)
    if not listed:
        for ref in references or []:
            if isinstance(ref, dict):
                out.update(_host_keys(ref.get("url")))
    return out | packages


def merge_keys(existing: Iterable[str] | None, new: Iterable[str]) -> list[str]:
    """Union, vendors first so the cap can only drop products."""
    return sorted({*(existing or []), *new}, key=lambda k: (":" in k, k))[:MAX_KEYS]


def vendor_pred(vendor: str, product: str = "", cve=Cve):
    """CVEs of a vendor, optionally only those naming ``product`` (both already normalised keys).

    The summary counts for a product too: NVD's product list is missing on most new CVEs.
    ``cve``: the table, or the columns of a query that selects its vendor_keys and summary.
    """
    cond = cve.vendor_keys.contains([vendor])
    if not product:
        return cond
    # Keys hold only word characters and single spaces, so they need no regex escaping.
    listed = func.array_to_string(cve.vendor_keys, "|").op("~")(rf"(^|\|){vendor}:([^|]* )?{product}")
    named = cve.summary.op("~*")(r"\m" + product.replace(" ", "[^[:alnum:]]+"))
    return and_(cond, or_(listed, named))


def label_from(key: str, affected: Iterable[object]) -> str | None:
    """The vendor's proper name, read from KEV's "Vendor Product" strings."""
    found: Counter[str] = Counter()
    for a in affected:
        words = html.unescape(a).split() if isinstance(a, str) else []
        for i in range(1, min(len(words), 5) + 1):
            name = " ".join(words[:i])
            if vendor_key(name) == key:
                found[name] += 1
                break
    return found.most_common(1)[0][0] if found else None


def vendor_label(session, key: str) -> str:
    rows = session.scalars(
        select(Cve.affected).where(Cve.vendor_keys.contains([key]), Cve.kev.is_(True)).limit(20)
    )
    return label_from(key, [a for row in rows for a in row or []]) or key
