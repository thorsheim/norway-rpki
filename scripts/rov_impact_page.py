#!/usr/bin/env python3
"""Write docs/preview/rov-impact/index.html from site/rov-impact.html (part of the ROV impact
preview: remove together with rov_impact.py). Shares styles and the CSP with the other pages."""
import os

import make_pages as M

CC = "NO"


def main():
    rd = lambda n: open(os.path.join(M.ROOT, "site", n), encoding="utf-8").read()
    tpl, page = rd("template.html"), rd("rov-impact.html")
    c = next(x for x in M.COUNTRIES if x["cc"] == CC)
    css = tpl[tpl.index("<style>") + 7:tpl.index("</style>")].strip("\n")
    for k, v in {"{{CSS}}": css, "{{FLAG}}": c["flag"], "{{PATH}}": c["path"], "{{ADJ}}": c["adj"],
                 "{{NAME_IN}}": c.get("in", c["name"]), "{{NAME}}": c["name"], "{{cc}}": CC.lower()}.items():
        page = page.replace(k, v)
    assert "{{" not in page
    out = os.path.join(M.ROOT, "docs", "preview", "rov-impact")
    os.makedirs(out, exist_ok=True)
    open(os.path.join(out, "index.html"), "w", encoding="utf-8").write(M.with_csp(page))
    print("wrote docs/preview/rov-impact/index.html")


if __name__ == "__main__":
    main()
