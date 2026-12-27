"""The one HTML layout every CVEnom email uses. Colours are DESIGN.md's day and night editions.

Styles live once in <head>, not on every row: it keeps a full brief far below Gmail's 102 KB clipping limit.
Arguments named ``*_html`` are markup built here; everything else is plain text and is escaped here.
"""

from __future__ import annotations

import base64
import html
from collections.abc import Iterable
from datetime import date, datetime

from cvenom.models import Cve
from cvenom.readmodels import product_label

LINE_MAX = 200
LOGO_CID = "logo@cvenom"
# frontend/public/icons/icon-192.png at 56px in 16 colours. Attached, so no mail app fetches anything.
LOGO_PNG = base64.b64decode(
    "iVBORw0KGgoAAAANSUhEUgAAADgAAAA4CAMAAACfWMssAAAAJ1BMVEUPFyAMFh8XGSIsHyZMKCxuMjO0RUDRTUb3WE7+Wk+YPTui"
    "QD2gPzz3Du5DAAAB00lEQVRIx+VWy4LDIAisCGq1//+9i4A2D026aXvZ5dImZnCAAb3d/rE5s1+CwCMSG6KHl8EOkEJM6c6WUgyE"
    "4F6CURDM01KgcyjgFqZQhGOczw2Wolh/zP4Ih1E/i4U4K2weqbR3eIqL5G8tlfzrKZ4gFTcgZQHMkIobrx6teVkLfph454MgBxmC"
    "vMKpdKpwVuHnXVUcJvHorJqUH2KZpIKWn3vCLSEIi9e+wRTqoVf3HjZbOqpL2WgZrBSDqpjCo/omt9/QQjdcrt1R/5oGi5f0rbfU"
    "CMmKJjAE/gIAbbtU00K7KB31DYEqjqD1ioaXqFdsxVWYlidRxXH/N1zQ0pct16cr2VCrxZXEoCoN6mpBbBGikpcIUTzwELDtOLsi"
    "4MV3C6B6wrYh9U6k7kyYrYBCARqw0vImFRE2NSBssrMA8jeFWn1a9om50reAW6o1cphTnSZHCn+QnFk5opRPnA3LMRWAirBraSeA"
    "qeS6ePNEclORr5/3Ih+1VZ02PHn0Sent2+qwkTvRQSOfjA4bp3k0rQ6H1SKc7bA6G491JMfheDwbyDbKM3zuCGCyLxw67qPH3PWD"
    "9fpRzjk4uDy4r1xX5F516YJ0/Ur2xiXwjWvnH7MfQowkxM6/yqYAAAAASUVORK5CYII="
)

_CSS = (
    "body,.g{margin:0;background:#f3f5f8}"
    "td{font:14px/20px 'Public Sans',-apple-system,'Segoe UI',Helvetica,Arial,sans-serif;color:#4f5f70;"
    "vertical-align:top;padding:0}"
    "a{color:#1d5c96;text-decoration:none}"
    ".h{background:#0f1720;padding:16px 24px;color:#9aa9b9;font-size:13px;vertical-align:middle}"
    ".h b{color:#e6edf4;font-size:18px;padding-left:8px}.h img{vertical-align:middle}"
    ".p{background:#fff;padding:24px;border:1px solid #d9e0e8;border-top:0}"
    "h1,h2,h3{margin:0;color:#1c2733;font-size:24px;line-height:30px}"
    "h2{font-size:18px;line-height:24px;padding:30px 0 4px}h3{font-size:14px;line-height:20px;color:#b3261e;padding:10px 0 2px}"
    ".r td{border-top:1px solid #d9e0e8;padding:11px 0}.r .s{width:62px;font-size:12px;line-height:16px}"
    ".s b{display:block;font:600 18px/22px 'IBM Plex Mono',Menlo,Consolas,monospace}"
    ".t{color:#1c2733;font-size:15px;font-weight:600}.i{font:13px/20px 'IBM Plex Mono',Menlo,Consolas,monospace}"
    ".n{color:#1c2733}.x{color:#b3261e}.c4{color:#b3363d}.c3{color:#703406}.c2{color:#89691b}.c1{color:#195c2e}"
    ".b{display:inline-block;margin-top:24px;background:#1d5c96;color:#fff;font-size:15px;font-weight:600;"
    "padding:11px 20px;border-radius:6px}.f{padding:16px 24px;font-size:13px}.f a{text-decoration:underline}"
)
# A block of its own: a mail app that rejects the media query then still keeps the styles above.
_NIGHT = (
    "@media(prefers-color-scheme:dark){body,.g{background:#0f1720}td{color:#9aa9b9}a{color:#79b4e8}"
    ".p{background:#141e29;border-color:#263445}h1,h2,.t,.n{color:#e6edf4}.r td{border-color:#263445}"
    "h3,.x{color:#ff5a4f}.c4{color:#fb5f64}.c3{color:#f49e39}.c2{color:#f2dd5a}.c1{color:#46d193}"
    ".b{background:#79b4e8;color:#13202d}}"
)
_TABLE = '<table role="presentation" width="100%" cellpadding="0" cellspacing="0" border="0"'


def one_line(text: str | None) -> str:
    """Stored text is HTML-escaped and may hold line breaks that would fake a section."""
    line = " ".join(html.unescape(text or "").split())
    return line if len(line) <= LINE_MAX else line[: LINE_MAX - 1].rstrip() + "…"


def product_name(c: Cve) -> str:
    """KEV joins vendor and product, which often repeats the vendor: "XWiki XWiki Platform"."""
    words = one_line(product_label(c)).replace("_", " ").split()
    folded = [w.casefold() for w in words]
    for n in range(len(words) // 2, 0, -1):
        if folded[:n] == folded[n:2 * n]:
            words = words[n:]
            break
    return " ".join(words)


def cve_url(c: Cve, app_url: str | None) -> str:
    return f"{app_url}/threats/{c.cve_id}" if app_url else f"https://nvd.nist.gov/vuln/detail/{c.cve_id}"


def link(text: str, url: str, cls: str = "") -> str:
    attr = f' class="{cls}"' if cls else ""
    return f'<a{attr} href="{html.escape(url)}">{html.escape(text)}</a>'


def severity(cvss: float | None) -> tuple[str, str]:
    """(css class, word): severity is never shown by colour alone."""
    if cvss is None:
        return "", "No score"
    return next(((k, w) for low, k, w in ((9, "c4", "Critical"), (7, "c3", "High"), (4, "c2", "Medium"))
                 if cvss >= low), ("c1", "Low"))


def table(rows_html: Iterable[str]) -> str:
    return f'{_TABLE} class="r">{"".join(rows_html)}</table>'


def cve_row(c: Cve, why: str, app_url: str | None, *, summary: bool = True) -> str:
    cls, word = severity(c.cvss)
    name = product_name(c)
    score = f"<b>{c.cvss}</b>" if c.cvss is not None else ""
    parts = [link(name or c.cve_id, cve_url(c, app_url), "t")]
    detail = [f'<span class="i">{html.escape(c.cve_id)}</span>'] if name else []
    if why:
        detail.append(f'<span class="{"x" if c.kev else "n"}">{html.escape(why)}</span>')
    if detail:
        parts.append(" &nbsp;".join(detail))
    # Without a product name the summary is all that says what this is.
    if c.summary and (summary or not name):
        parts.append(html.escape(one_line(c.summary)))
    return f'<tr><td class="s {cls}">{score}{word}</td><td>{"<br>".join(parts)}</td></tr>'


def story_row(s: dict, source: str) -> str:
    return f'<tr><td>{link(one_line(s["title"]), s["url"], "t")}<br>{html.escape(source)}</td></tr>'


def fact_row(name: str, value: str) -> str:
    return f'<tr><td width="140">{html.escape(name)}</td><td class="n">{html.escape(value)}</td></tr>'


def section(title: str, body_html: str, note: str = "") -> str:
    small = f" ({html.escape(note)})" if note else ""
    return f"<h2>{html.escape(title)}{small}</h2>{body_html}"


def button(text: str, url: str) -> str:
    return link(text, url, "b")


def page(kind: str, when: date | datetime, heading: str, body_html: str, footer_html: str) -> str:
    return (
        '<!DOCTYPE html><html lang="en"><head><meta charset="utf-8">'
        '<meta name="viewport" content="width=device-width"><meta name="color-scheme" content="light dark">'
        f"<title>{html.escape(heading)}</title><style>{_CSS}</style><style>{_NIGHT}</style></head><body>"
        f'{_TABLE} class="g"><tr><td align="center">'
        '<table role="presentation" width="640" cellpadding="0" cellspacing="0" border="0" '
        'style="width:100%;max-width:640px;text-align:left">'
        f'<tr><td class="h" bgcolor="#0f1720"><img src="cid:{LOGO_CID}" width="28" height="28" alt=""><b>CVEnom</b></td>'
        f'<td class="h" bgcolor="#0f1720" align="right">{html.escape(kind)}<br>{when:%a %d %b %Y}</td></tr>'
        f'<tr><td class="p" colspan="2"><h1>{html.escape(heading)}</h1>{body_html}</td></tr>'
        f'<tr><td class="f" colspan="2">{footer_html}</td></tr></table></td></tr></table></body></html>'
    )
