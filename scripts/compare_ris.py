#!/usr/bin/env python3
"""Compare RIPE RIS whois dumps with the per-ASN RIPEstat lookups the dashboard uses today.

Today each ASN costs one RIPEstat announced-prefixes request (routes seen by >= 10 RIS peers
at some point in the last 24 hours). The RIS whois dumps list every route RIS sees right now,
with the number of peers seeing it, in two files. This script checks whether the dumps give
the same announced prefixes per ASN, at several peer thresholds, using the announced prefixes
the last daily run stored in each country's state.json.

For a sample of ASNs where the two disagree, it asks RIPEstat again now, to tell apart
differences caused by the time between the daily run and the dump from differences in method.

Writes a Markdown report to $GITHUB_STEP_SUMMARY (if set) and JSON to --out.
"""
import argparse
import collections
import ipaddress
import json
import os
import re
import sys
import time
import urllib.request
import zlib

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import build_data as B  # noqa: E402  (UA, get(), traffic counter)
from countries import COUNTRIES, data_dir  # noqa: E402

DUMPS = {4: "https://www.ris.ripe.net/dumps/riswhoisdump.IPv4.gz",
         6: "https://www.ris.ripe.net/dumps/riswhoisdump.IPv6.gz"}
THRESHOLDS = [1, 3, 5, 10, 13, 20]
SAMPLE = 150  # ASNs re-checked live at RIPEstat
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def download(url):
    t0 = time.time()
    req = urllib.request.Request(url, headers={"User-Agent": B.UA})
    with urllib.request.urlopen(req, timeout=600) as r:
        raw = r.read(B.MAX_WIRE + 1)
        modified = r.headers.get("Last-Modified")
    if len(raw) > B.MAX_WIRE:
        raise B.TooLarge(url)
    text = B._gunzip(raw, B.MAX_BODY).decode("utf-8", "replace")
    return text, len(raw), time.time() - t0, modified


def parse(text):
    """{asn: {prefix: peers}}; lines are 'origin<TAB>prefix<TAB>peers', '%' lines are comments.
    An origin written as a set ({a,b}) counts for each member."""
    out, bad, lines = collections.defaultdict(dict), 0, 0
    for line in text.splitlines():
        if not line.strip() or line.startswith("%"):
            continue
        lines += 1
        parts = line.split()
        if len(parts) < 3:
            bad += 1
            continue
        origin, prefix, peers = parts[0], parts[1], parts[2]
        try:
            prefix = str(ipaddress.ip_network(prefix, strict=False))
            peers = int(peers)
        except ValueError:
            bad += 1
            continue
        for a in re.findall(r"\d+", origin):
            a = int(a)
            out[a][prefix] = max(peers, out[a].get(prefix, 0))
    return out, lines, bad


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", default="ris_compare.json")
    args = ap.parse_args()

    dump, meta = {}, {}
    for v, url in DUMPS.items():
        text, nbytes, secs, modified = download(url)
        d, lines, bad = parse(text)
        for a, ps in d.items():
            dump.setdefault(a, {}).update(ps)
        meta[f"ipv{v}"] = {"bytes": nbytes, "seconds": round(secs, 1), "lines": lines, "unparsed": bad,
                           "last_modified": modified, "sample": text.splitlines()[:3] + [l for l in text.splitlines() if l and not l.startswith("%")][:3]}
        print(f"IPv{v} dump: {nbytes / 1e6:.1f} MB in {secs:.1f} s, {lines} routes, {bad} unparsed, Last-Modified {modified}")

    result = {"dumps": meta, "countries": {}, "thresholds": THRESHOLDS}
    disagreements = []  # (cc, asn) at threshold 10
    for cc in COUNTRIES:
        d = os.path.join(ROOT, data_dir(cc))
        state = json.load(open(os.path.join(d, "state.json")))["asns"]
        gen = json.load(open(os.path.join(d, "meta.json")))["generated"]
        per = {}
        for t in THRESHOLDS:
            c = collections.Counter()
            for a, s in state.items():
                cur = set(s.get("ann") or {})
                new = {p for p, n in dump.get(int(a), {}).items() if n >= t}
                c["prefixes_now"] += len(cur)
                c["prefixes_dump"] += len(new)
                c["both"] += len(cur & new)
                c["only_now"] += len(cur - new)
                c["only_dump"] += len(new - cur)
                c["asns"] += 1
                c["routed_now"] += bool(cur)
                c["routed_dump"] += bool(new)
                c["routed_differs"] += bool(cur) != bool(new)
                c["asn_exact"] += cur == new
                if t == 10 and cur != new:
                    disagreements.append((cc, int(a), sorted(cur - new), sorted(new - cur)))
            per[t] = dict(c)
        result["countries"][cc] = {"state_generated": gen, "by_threshold": per}

    # re-check a sample of disagreeing ASNs at RIPEstat now
    start = (B.dt.datetime.now(B.dt.timezone.utc) - B.dt.timedelta(hours=24)).strftime("%Y-%m-%dT%H:%M")
    explained = collections.Counter()
    examples = []
    for cc, a, only_now, only_dump in disagreements[:SAMPLE]:
        try:
            j = B.get(f"{B.RIPESTAT}/announced-prefixes/data.json?resource=AS{a}&starttime={start}"
                      f"&min_peers_seeing={B.MIN_PEERS}&sourceapp={B.SOURCEAPP}", tries=3, timeout=90)
            live = {str(ipaddress.ip_network(p["prefix"], strict=False)) for p in j["data"].get("prefixes", [])}
        except Exception as e:
            explained["recheck_failed"] += 1
            continue
        new = {p for p, n in dump.get(a, {}).items() if n >= 10}
        if live == new:
            explained["live_now_equals_dump (time gap)"] += 1
        else:
            gone = [p for p in only_now if p in live and p not in new]      # RIPEstat (24h) has it, dump does not
            extra = [p for p in only_dump if p in new and p not in live]    # dump has it, RIPEstat does not
            explained["still_differs (method)"] += 1
            if len(examples) < 25:
                examples.append({"country": cc, "asn": a, "ripestat_24h_not_in_dump": gone[:5],
                                 "dump_not_in_ripestat": extra[:5],
                                 "dump_peers": {p: dump.get(a, {}).get(p) for p in (gone + extra)[:8]}})
    result["recheck"] = {"sampled": min(SAMPLE, len(disagreements)), "of": len(disagreements),
                         "outcome": dict(explained), "examples": examples, "traffic": B.TRAFFIC}
    json.dump(result, open(args.out, "w"), indent=1)

    # Markdown summary
    md = ["## RIS whois dump vs RIPEstat announced-prefixes", ""]
    for v, m in meta.items():
        md.append(f"- {v}: {m['bytes'] / 1e6:.1f} MB, {m['seconds']} s, {m['lines']} routes ({m['unparsed']} unparsed), Last-Modified {m['last_modified']}")
    md += ["", "| Threshold | Prefixes now | In dump | Both | Only now | Only dump | Same prefix set (ASNs) | Routed status differs |",
           "|---|---|---|---|---|---|---|---|"]
    for t in THRESHOLDS:
        s = collections.Counter()
        for c in result["countries"].values():
            s.update(c["by_threshold"][t])
        md.append(f"| ≥{t} peers | {s['prefixes_now']} | {s['prefixes_dump']} | {s['both']} ({100 * s['both'] / max(1, s['prefixes_now']):.1f}%) | "
                  f"{s['only_now']} | {s['only_dump']} | {s['asn_exact']} of {s['asns']} | {s['routed_differs']} |")
    md += ["", f"Re-checked live at RIPEstat (≥10 peers): {result['recheck']['sampled']} of {result['recheck']['of']} disagreeing ASNs: {dict(explained)}"]
    text = "\n".join(md)
    print(text)
    if os.environ.get("GITHUB_STEP_SUMMARY"):
        open(os.environ["GITHUB_STEP_SUMMARY"], "a").write(text + "\n")
    print("RESULT_JSON " + json.dumps(result))


if __name__ == "__main__":
    main()
