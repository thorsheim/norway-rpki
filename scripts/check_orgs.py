#!/usr/bin/env python3
"""Check the RIPE Database organisation lookup against real data: how many of each country's
ASNs get an organisation, whether names come through (the public dumps strip personal data),
and what the organisation counts look like. Read-only: writes nothing to the repository."""
import collections
import json
import os
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import build_data as B  # noqa: E402
from countries import COUNTRIES, data_dir  # noqa: E402

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
t0 = time.time()
orgs = B.load_orgs()
print(f"loaded {len(orgs)} aut-nums with an organisation in {time.time() - t0:.0f} s; traffic {B.TRAFFIC}")
named = sum(1 for h, n in orgs.values() if n)
print(f"with a real organisation name: {named} ({100 * named / len(orgs):.1f}%)")
for a in (2119, 1299, 224, 5466, 1136, 3292, 2852):
    print(f"  AS{a}: {orgs.get(a)}")
md = ["| Country | ASNs | With organisation | Organisations (all) | ... routed | Holding 2+ ASNs (all) | ... routed | ASNs in those |", "|---|---|---|---|---|---|---|---|"]
for cc in COUNTRIES:
    rows = json.load(open(os.path.join(ROOT, data_dir(cc), f"{cc.lower()}_asns_rpki.json")))
    for r in rows:
        r["org_id"], r["org_name"] = B.org_key(r["asn"], orgs.get(r["asn"]))
    R = [r for r in rows if r["routed"] == "yes"]
    c = B.org_counts(rows, R)
    md.append(f"| {cc} | {len(rows)} | {len(rows) - c['no_org']} | {c['orgs']} | {c['orgs_routed']} | {c['multi_orgs']} | {c['multi_orgs_routed']} | {c['multi_asns_routed']} |")
    top = B.org_table(rows)[:5]
    print(cc, "top:", [(o["name"][:30], o["registered"], o["routed"]) for o in top])
    merged = collections.Counter(r["org_id"] for r in rows if r["org_id"].startswith("n:"))
    handles = collections.defaultdict(set)
    for r in rows:
        if orgs.get(r["asn"]) and r["org_id"].startswith("n:"):
            handles[r["org_id"]].add(orgs[r["asn"]][0])
    print(cc, "names spanning several org objects:", sum(len(v) > 1 for v in handles.values()))
text = "\n".join(md)
print(text)
if os.environ.get("GITHUB_STEP_SUMMARY"):
    open(os.environ["GITHUB_STEP_SUMMARY"], "a").write("## Organisations from the RIPE Database\n\n" + text + "\n")
