#!/usr/bin/env python3
"""Write the dashboard pages from the templates in site/.

* site/template.html -> one page per country. Norway stays at the site root (docs/index.html,
  data in docs/data); the others live in docs/<cc>/index.html with data in docs/<cc>/data.
* site/overview.html -> docs/overview/index.html, all countries side by side (docs/nordic/ redirects there). It reads the
  country data files in the browser and shares the country pages' styles.
Run after editing either template.
"""
import base64
import hashlib
import json
import os
import re
import urllib.parse

from countries import COUNTRIES as COUNTRY_LIST, data_dir, path

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def flag(bg, cross, x, w, y, h, inner=None, border=False):
    """Nordic cross flag as an SVG data URI (32x32, rounded)."""
    svg = (f"<svg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 32 32'>"
           f"<rect width='32' height='32' rx='7' fill='{bg}'{' stroke=\"#c9c5bc\" stroke-width=\"1.5\"' if border else ''}/>"
           f"<rect x='{x}' width='{w}' height='32' fill='{cross}'/><rect y='{y}' width='32' height='{h}' fill='{cross}'/>")
    if inner:
        c, ix, iw, iy, ih = inner
        svg += f"<rect x='{ix}' width='{iw}' height='32' fill='{c}'/><rect y='{iy}' width='32' height='{ih}' fill='{c}'/>"
    svg += "</svg>"
    return "data:image/svg+xml," + urllib.parse.quote(svg, safe="/:=' ")


def flag_cz():
    svg = ("<svg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 32 32'><clipPath id='r'><rect width='32' height='32' rx='7'/></clipPath>"
           "<g clip-path='url(#r)'><rect width='32' height='16' fill='#fff'/><rect y='16' width='32' height='16' fill='#d7141a'/>"
           "<path d='M0 0L17 16L0 32Z' fill='#11457e'/></g><rect width='32' height='32' rx='7' fill='none' stroke='#c9c5bc' stroke-width='1.5'/></svg>")
    return "data:image/svg+xml," + urllib.parse.quote(svg, safe="/:=' ")


def tricolour(top, mid, bottom, stripes=(1, 1, 1), border=False, vertical=False):
    """Striped flag: horizontal (Estonia, Latvia, Lithuania, Netherlands) or vertical (Ireland,
    first colour at the hoist); stripe sizes in proportion."""
    total, y, rects = sum(stripes), 0.0, ""
    for colour, h in zip((top, mid, bottom), stripes):
        hh = 32 * h / total
        rects += (f"<rect x='{y:.2f}' width='{hh + 0.05:.2f}' height='32' fill='{colour}'/>" if vertical else
                  f"<rect y='{y:.2f}' width='32' height='{hh + 0.05:.2f}' fill='{colour}'/>")
        y += hh
    svg = ("<svg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 32 32'><clipPath id='r'><rect width='32' height='32' rx='7'/></clipPath>"
           f"<g clip-path='url(#r)'>{rects}</g>"
           + ("<rect width='32' height='32' rx='7' fill='none' stroke='#c9c5bc' stroke-width='1.5'/>" if border else "") + "</svg>")
    return "data:image/svg+xml," + urllib.parse.quote(svg, safe="/:=' ")


FLAGS = {
    "NO": flag("#ba0c2f", "#fff", 9, 5, 13.5, 5, inner=("#00205b", 10.25, 2.5, 14.75, 2.5)),
    "SE": flag("#006aa7", "#fecc02", 9, 5, 13.5, 5),
    "FI": flag("#fff", "#002f6c", 8.5, 6, 13, 6, border=True),
    "DK": flag("#c8102e", "#fff", 9.5, 4, 14, 4),
    "IS": flag("#02529c", "#fff", 8.5, 6, 13, 6, inner=("#dc1e35", 10, 3, 14.5, 3)),
    "EE": tricolour("#0072ce", "#000", "#fff", border=True),
    "LV": tricolour("#9e3039", "#fff", "#9e3039", stripes=(2, 1, 2)),
    "LT": tricolour("#fdb913", "#006a44", "#c1272d"),
    "IE": tricolour("#169b62", "#fff", "#ff883e", vertical=True),
    "NL": tricolour("#ae1c28", "#fff", "#21468b"),
    "CZ": flag_cz(),
}

# one entry per country, in switcher order, from scripts/countries.py
COUNTRIES = [{"cc": cc, **c, "path": path(cc), "dir": data_dir(cc)[:-len("/data")], "flag": FLAGS[cc]}
             for cc, c in COUNTRY_LIST.items()]


OVERVIEW_ICON = "data:image/svg+xml," + urllib.parse.quote(
    "<svg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 32 32'>"
    "<rect width='15' height='15' rx='4' fill='#ba0c2f'/><rect x='17' width='15' height='15' rx='4' fill='#006aa7'/>"
    "<rect y='17' width='15' height='15' rx='4' fill='#002f6c'/><rect x='17' y='17' width='15' height='15' rx='4' fill='#c8102e'/></svg>",
    safe="/:=' ")


def switcher(cur):
    links = (f'<a href="/overview/"{" aria-current=\"page\"" if cur == "overview" else ""}><img src="{OVERVIEW_ICON}" alt="">Country overview</a>'
             + "".join(
        f'<a href="{c["path"]}"{" aria-current=\"page\"" if c is cur else ""}><img src="{c["flag"]}" alt="">{c["name"]}</a>'
        for c in COUNTRIES))
    return f'    <nav class="nr-countries" aria-label="Country">{links}</nav>'


def with_csp(html):
    """Add a Content-Security-Policy that allows only this site's own files plus the page's own
    inline scripts (by hash). Nothing else can run, load or be sent anywhere."""
    hashes = ["'sha256-%s'" % base64.b64encode(hashlib.sha256(m.encode()).digest()).decode()
              for m in re.findall(r"<script>(.*?)</script>", html, flags=re.S)]
    csp = ("default-src 'none'; script-src 'self' " + " ".join(hashes) + "; style-src 'self' 'unsafe-inline'; "
           "img-src 'self' data:; connect-src 'self'; base-uri 'none'; form-action 'none'")
    meta = f'<meta http-equiv="Content-Security-Policy" content="{csp}">'
    assert '<meta charset="utf-8">' in html
    return html.replace('<meta charset="utf-8">', '<meta charset="utf-8">\n' + meta, 1)


def main():
    tpl = open(os.path.join(ROOT, "site", "template.html"), encoding="utf-8").read()
    for c in COUNTRIES:
        page = tpl
        for k, v in {"{{SWITCHER}}": switcher(c), "{{FLAG}}": c["flag"], "{{PATH}}": c["path"], "{{TZ}}": c["tz"],
                     "{{ADJ}}": c["adj"], "{{NAME_IN}}": c.get("in", c["name"]), "{{NAME}}": c["name"], "{{CC}}": c["cc"], "{{cc}}": c["cc"].lower()}.items():
            page = page.replace(k, v)
        assert "{{" not in page, c["cc"]
        out = os.path.join(ROOT, c["dir"])
        os.makedirs(os.path.join(out, "data"), exist_ok=True)
        open(os.path.join(out, "index.html"), "w", encoding="utf-8").write(with_csp(page))
        print("wrote", os.path.relpath(os.path.join(out, "index.html"), ROOT))

    css = tpl[tpl.index("<style>") + 7:tpl.index("</style>")].strip("\n")
    nordic = open(os.path.join(ROOT, "site", "overview.html"), encoding="utf-8").read()
    cj = [{"cc": c["cc"], "name": c["name"], "tz": c["tz"], "path": c["path"], "flag": c["flag"],
           "data": "../" + (c["dir"][len("docs/"):] + "/" if c["dir"] != "docs" else "") + "data/"} for c in COUNTRIES]
    for k, v in {"{{CSS}}": css, "{{SWITCHER}}": switcher("overview"), "{{ICON}}": OVERVIEW_ICON,
                 "{{COUNTRIES_JSON}}": json.dumps(cj, ensure_ascii=False)}.items():
        nordic = nordic.replace(k, v)
    assert "{{" not in nordic, "nordic placeholders left"
    os.makedirs(os.path.join(ROOT, "docs", "overview"), exist_ok=True)
    open(os.path.join(ROOT, "docs", "overview", "index.html"), "w", encoding="utf-8").write(with_csp(nordic))
    print("wrote docs/overview/index.html")
    # the overview first lived at /nordic/; keep that address working
    os.makedirs(os.path.join(ROOT, "docs", "nordic"), exist_ok=True)
    open(os.path.join(ROOT, "docs", "nordic", "index.html"), "w", encoding="utf-8").write(with_csp(
        '<!doctype html><html lang="en"><head><meta charset="utf-8"><title>RPKI country overview</title>'
        '<link rel="canonical" href="https://rpki.thorsheim.net/overview/"><meta http-equiv="refresh" content="0; url=/overview/">'
        '<script>location.replace("/overview/" + location.hash)</script></head>'
        '<body><p>The overview has moved to <a href="/overview/">rpki.thorsheim.net/overview/</a>.</p></body></html>\n'))
    print("wrote docs/nordic/index.html (redirect)")


if __name__ == "__main__":
    main()
