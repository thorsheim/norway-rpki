#!/usr/bin/env python3
"""Build the RPKI dashboard datasets for one country (see scripts/countries.py).

Collects:
  * every validated ROA and ASPA (rpki-client console, rpki.json, all five RIR trust anchors)
  * the country's ASNs (RIPEstat country-resource-list + ipverse asn-info registry country)
  * exact announcements per ASN (RIPE RIS whois dumps, routes seen by >=10 RIS peers; falls back
    to RIPEstat announced-prefixes, >=10 peers in the last 24h, if the dumps cannot be fetched)
  * upstream-side neighbours per routed ASN (RIPEstat asn-neighbours)
  * publication hosts of each ASN's ROAs/ASPAs (rpki-client console AS pages)

Then validates every announcement (RFC 6811) against the full VRP set and writes
<out>/<cc>_*.json for the static dashboard, plus a daily history of headline figures.

Usage:
  python scripts/build_data.py --country NO --out docs/data        # full run (needs internet)
  python scripts/build_data.py --country SE --out docs/se/data --rpki-file /tmp/rpki.json  # share one rpki.json download
  python scripts/build_data.py --country NO --out X --from-raw raw.json  # re-analyse a saved raw snapshot
"""
import argparse
import collections
import csv
import datetime as dt
import email.utils
import hashlib
import io
import ipaddress as ip
import json
import os
import re
import sys
import threading
import time
import zlib
import urllib.error
import urllib.parse
import urllib.request
from concurrent.futures import ThreadPoolExecutor

UA = "norway-rpki-dashboard/1.0 (+https://github.com/thorsheim/norway-rpki)"
SOURCEAPP = "norway-rpki-dashboard"
RIPESTAT = "https://stat.ripe.net/data"
CONSOLE = "https://console.rpki-client.org"
IPVERSE_ASINFO = "https://raw.githubusercontent.com/ipverse/asn-info/master/as.csv"
MIN_PEERS = 10
PUB_REFRESH_DAYS = 14

from countries import COUNTRIES  # noqa: E402  (scripts/countries.py)
CC = "NO"  # set from --country in main()
C = COUNTRIES[CC]


def log(*a):
    print(time.strftime("%H:%M:%S"), *a, file=sys.stderr, flush=True)


# Traffic counter: requests and bytes per host for this run (bytes as transferred, i.e. compressed
# when the server compresses; failed attempts count as requests).
TRAFFIC = {}
_TLOCK = threading.Lock()


def _count(url, nbytes):
    host = urllib.parse.urlsplit(url).hostname
    with _TLOCK:
        t = TRAFFIC.setdefault(host, {"requests": 0, "bytes": 0})
        t["requests"] += 1
        t["bytes"] += nbytes


RIS_DUMPS = ["https://www.ris.ripe.net/dumps/riswhoisdump.IPv4.gz",
             "https://www.ris.ripe.net/dumps/riswhoisdump.IPv6.gz"]

RIPE_DB = {"aut-num": "https://ftp.ripe.net/ripe/dbase/split/ripe.db.aut-num.utf8.gz",
           "organisation": "https://ftp.ripe.net/ripe/dbase/split/ripe.db.organisation.utf8.gz"}

MAX_WIRE = 200 * 1024 * 1024     # largest response accepted as transferred (rpki.json is ~5 MB compressed)
MAX_BODY = 1024 * 1024 * 1024    # largest response accepted after decompression (rpki.json is ~100 MB)


class TooLarge(Exception):
    pass


def _gunzip(data, limit):
    """gzip.decompress with a ceiling, so a hostile or broken server cannot exhaust memory."""
    d = zlib.decompressobj(16 + zlib.MAX_WBITS)
    out = d.decompress(data, limit + 1)
    if len(out) > limit or d.unconsumed_tail:
        raise TooLarge(f"decompressed response larger than {limit} bytes")
    return out


def get(url, tries=5, timeout=300, as_json=True):
    last = None
    for i in range(tries):
        try:
            req = urllib.request.Request(url, headers={"User-Agent": UA, "Accept-Encoding": "gzip"})
            try:
                with urllib.request.urlopen(req, timeout=timeout) as r:
                    body = r.read(MAX_WIRE + 1)
                    enc = (r.headers.get("Content-Encoding") or "").lower()
                if len(body) > MAX_WIRE:
                    raise TooLarge(f"response larger than {MAX_WIRE} bytes")
            except Exception:
                _count(url, 0)
                raise
            _count(url, len(body))
            if enc == "gzip":
                body = _gunzip(body, MAX_BODY)
            return json.loads(body) if as_json else body.decode("utf-8", "replace")
        except urllib.error.HTTPError as e:
            last = e
            if e.code == 404:
                raise
            time.sleep(min(60, 3 * 2 ** i))
        except TooLarge:  # retrying would only download it again
            raise
        except Exception as e:  # network hiccup
            last = e
            time.sleep(min(60, 3 * 2 ** i))
    raise RuntimeError(f"GET failed after {tries} tries: {url}: {last}")




def parse_ris_dump(text):
    """{asn: {prefix: peers}} from a RIS whois dump: 'origin<TAB>prefix<TAB>peers' lines, '%' lines
    are comments. An origin written as a set ({a,b}) counts for each member."""
    out = collections.defaultdict(dict)
    for line in text.splitlines():
        if not line or line.startswith("%"):
            continue
        parts = line.split()
        if len(parts) < 3:
            continue
        try:
            prefix, peers = str(ip.ip_network(parts[1], strict=False)), int(parts[2])
        except ValueError:
            continue
        for a in re.findall(r"\d+", parts[0]):
            a = int(a)
            out[a][prefix] = max(peers, out[a].get(prefix, 0))
    return out


def load_ris(cache_file=None):
    """Announced prefixes per ASN (seen by >= MIN_PEERS RIS peers) from the two RIS whois dumps,
    downloaded once per run and cached for the other countries. Returns ({asn: [prefixes]}, time)."""
    if cache_file and os.path.exists(cache_file):
        c = json.load(open(cache_file))
        return {int(a): p for a, p in c["asns"].items()}, c["time"]
    ann, times = collections.defaultdict(list), []
    for url in RIS_DUMPS:
        req = urllib.request.Request(url, headers={"User-Agent": UA})
        try:
            with urllib.request.urlopen(req, timeout=600) as r:
                raw = r.read(MAX_WIRE + 1)
                lm = r.headers.get("Last-Modified")
        except Exception:
            _count(url, 0)
            raise
        _count(url, len(raw))
        if len(raw) > MAX_WIRE:
            raise TooLarge(url)
        for a, ps in parse_ris_dump(_gunzip(raw, MAX_BODY).decode("utf-8", "replace")).items():
            ann[a] += [p for p, n in ps.items() if n >= MIN_PEERS]
        if lm:
            times.append(email.utils.parsedate_to_datetime(lm).astimezone(dt.timezone.utc))
    if sum(len(v) for v in ann.values()) < 500000:  # the full table is ~1.2 M IPv4 + ~0.3 M IPv6 routes
        raise RuntimeError("RIS dumps look truncated")
    when = (min(times) if times else dt.datetime.now(dt.timezone.utc)).strftime("%Y-%m-%dT%H:%M:%S")
    if cache_file:
        json.dump({"time": when, "asns": ann}, open(cache_file, "w"))
    return dict(ann), when


def _ripe_objects(text, kind, keys):
    """Yield {attribute: first value} for each object of one type in a RIPE Database split file."""
    obj = None
    for line in text.splitlines():
        if not line.strip():
            if obj:
                yield obj
            obj = None
            continue
        if line[0] in " \t+%#":
            continue
        k, _, v = line.partition(":")
        k = k.strip().lower()
        if k == kind:
            obj = {kind: v.strip()}
        elif obj is not None and k in keys and k not in obj:
            obj[k] = v.strip()
    if obj:
        yield obj


def load_orgs(cache_file=None):
    """{asn: [org handle, org name or None]} for every aut-num in the RIPE Database that names an
    organisation (its org: attribute), from two public split files downloaded once per run."""
    if cache_file and os.path.exists(cache_file):
        return {int(a): v for a, v in json.load(open(cache_file)).items()}
    texts = {}
    for kind, url in RIPE_DB.items():
        req = urllib.request.Request(url, headers={"User-Agent": UA})
        try:
            with urllib.request.urlopen(req, timeout=600) as r:
                raw = r.read(MAX_WIRE + 1)
        except Exception:
            _count(url, 0)
            raise
        _count(url, len(raw))
        if len(raw) > MAX_WIRE:
            raise TooLarge(url)
        texts[kind] = _gunzip(raw, MAX_BODY).decode("utf-8", "replace")
    names = {}
    for o in _ripe_objects(texts["organisation"], "organisation", {"org-name"}):
        n = o.get("org-name", "")
        names[o["organisation"].upper()] = None if (not n or n.lower().startswith("dummy")) else n
    out = {}
    for o in _ripe_objects(texts["aut-num"], "aut-num", {"org"}):
        m = re.fullmatch(r"AS(\d+)", o["aut-num"].upper())
        if m and o.get("org"):
            h = o["org"].upper()
            out[int(m.group(1))] = [h, names.get(h)]
    if len(out) < 10000:  # the RIPE region has ~38,000 aut-nums
        raise RuntimeError("RIPE Database dump looks truncated")
    if cache_file:
        json.dump(out, open(cache_file, "w"))
    return out


def org_key(asn, org):
    """Group key and display name. Organisation objects with the same name are one organisation
    (large companies often have several); an ASN with no organisation stands alone."""
    if not org:
        return f"AS{asn}", None
    handle, name = org
    if name:
        return "n:" + re.sub(r"[\s,.]+", " ", name.casefold()).strip(), name
    return "h:" + handle, handle

def pmap(fn, items, workers=6):
    with ThreadPoolExecutor(workers) as ex:
        return list(ex.map(fn, items))


# ---------------------------------------------------------------- validation
def _parts(prefix):
    n = ip.ip_network(prefix, strict=False)
    bits = 32 if n.version == 4 else 128
    return n.version, int(n.network_address), n.prefixlen, bits


def build_index(roas):
    idx = collections.defaultdict(list)
    for r in roas:
        v, a, L, bits = _parts(r["prefix"])
        idx[(v, a >> (bits - L) if L else 0, L)].append(r)
    return idx


def rov(idx, prefix, origin):
    v, a, L, bits = _parts(prefix)
    cov = []
    for k in range(L + 1):
        cov.extend(idx.get((v, a >> (bits - k) if k else 0, k), ()))
    if not cov:
        return {"s": "N"}
    if any(r["asn"] == origin and r["maxLength"] >= L for r in cov):
        return {"s": "V"}
    same = [r for r in cov if r["asn"] == origin]
    return {"s": "I", "r": "maxLength" if same else "origin",
            "c": [[r["asn"], r["prefix"], r["maxLength"]] for r in cov[:6]]}


# ---------------------------------------------------------------- collection
MAX_REUSE = 0.10  # give up if RIPEstat fails for more than 10% of the networks


def collect(prev_rows=(), prev_state=None, rpki_file=None, asinfo_file=None, ris_file=None, org_file=None):
    now = dt.datetime.now(dt.timezone.utc)
    prev_asns = (prev_state or {}).get("asns", {})
    prev_up = {str(r["asn"]): r.get("upstreams_seen", "") for r in prev_rows}
    if rpki_file and os.path.exists(rpki_file):
        log("reading", rpki_file)
        rpki = json.load(open(rpki_file))
    else:
        log("downloading rpki.json")
        rpki = get(f"{CONSOLE}/rpki.json", timeout=900)
        if rpki_file:
            json.dump(rpki, open(rpki_file, "w"))
    log("rpki.json:", len(rpki["roas"]), "VRPs,", len(rpki.get("aspas", [])), "ASPAs, built", rpki["metadata"]["buildtime"])

    log("ASN lists")
    if asinfo_file and os.path.exists(asinfo_file):
        ascsv = open(asinfo_file, encoding="utf-8").read()
    else:
        ascsv = get(IPVERSE_ASINFO, as_json=False)
        if asinfo_file:
            open(asinfo_file, "w", encoding="utf-8").write(ascsv)
    names, ipverse_no = {}, set()
    for row in csv.DictReader(io.StringIO(ascsv)):
        names[row["asn"]] = row["description"]
        if row["country-code"] == CC:
            ipverse_no.add(int(row["asn"]))
    rir_no = set()
    try:
        cr = get(f"{RIPESTAT}/country-resource-list/data.json?resource={CC}&sourceapp={SOURCEAPP}")
        cr_asns = cr["data"]["resources"]["asn"]
    except Exception as e:  # RIPEstat hiccup: reuse yesterday's RIPE NCC list rather than failing the run
        cr_asns = [r["asn"] for r in prev_rows if r.get("in_rir_list") == "yes"]
        log(f"country-resource-list failed ({e}); reusing {len(cr_asns)} ASNs from the previous run")
        if not cr_asns:
            raise
    for x in cr_asns:
        s = str(x)
        if "-" in s:
            lo, hi = map(int, s.split("-"))
            rir_no.update(range(lo, hi + 1))
        else:
            rir_no.add(int(s))
    universe = sorted(ipverse_no | rir_no)
    log("universe:", len(universe), "ASNs")
    try:
        orgs = load_orgs(org_file)
        log(f"organisations: {sum(a in orgs for a in universe)} of {len(universe)} ASNs have one in the RIPE Database")
    except Exception as e:  # organisations are extra information: carry on without them
        log(f"RIPE Database organisations failed ({e}); continuing without")
        orgs = {}

    start = (now - dt.timedelta(hours=24)).strftime("%Y-%m-%dT%H:%M:%S")

    reused = {"announced": [], "neighbours": []}

    def announced(a):
        try:
            j = get(f"{RIPESTAT}/announced-prefixes/data.json?resource=AS{a}&starttime={start}"
                    f"&min_peers_seeing={MIN_PEERS}&sourceapp={SOURCEAPP}", tries=4, timeout=90)
            return a, [p["prefix"] for p in j["data"].get("prefixes", [])], j["data"].get("query_endtime")
        except Exception as e:  # one failing network should not sink the whole run: reuse yesterday's prefixes
            log(f"announced-prefixes AS{a} failed ({e}); reusing the previous run")
            reused["announced"].append(a)
            return a, sorted((prev_asns.get(str(a)) or {}).get("ann") or {}), None

    try:
        ris, ris_time = load_ris(ris_file)
        log(f"announced prefixes: RIS whois dumps ({ris_time})")
        ann = {a: (sorted(ris.get(a, [])), ris_time) for a in universe}
        ann_source = "ris-dumps"
    except Exception as e:  # dumps unavailable: one RIPEstat request per ASN, as before
        log(f"RIS dumps failed ({e}); announced prefixes from RIPEstat per ASN")
        ann = {a: (p, qt) for a, p, qt in pmap(announced, universe)}
        ann_source = "ripestat"
    if len(reused["announced"]) > MAX_REUSE * len(universe):
        raise RuntimeError(f"announced-prefixes failed for {len(reused['announced'])} of {len(universe)} ASNs")

    log("validating")
    idx = build_index(rpki["roas"])
    U = set(universe)
    vrp_by, aspa_by = collections.defaultdict(list), collections.defaultdict(list)
    for r in rpki["roas"]:
        if r["asn"] in U:
            vrp_by[r["asn"]].append(r)
    for x in rpki.get("aspas", []):
        if x["customer_asid"] in U:
            aspa_by[x["customer_asid"]].append(x["providers"])
    routed = [a for a in universe if ann[a][0]]

    def neighbours(a):
        try:
            j = get(f"{RIPESTAT}/asn-neighbours/data.json?resource=AS{a}&sourceapp={SOURCEAPP}", tries=4, timeout=90)
            nb = [[n["asn"], n["power"]] for n in j["data"].get("neighbours", []) if n.get("type") == "left"]
            return a, nb, j["data"].get("query_endtime")
        except Exception as e:  # reuse yesterday's neighbours (full list from state.json, else the top six shown on the page)
            log(f"asn-neighbours AS{a} failed ({e}); reusing the previous run")
            reused["neighbours"].append(a)
            nb = (prev_asns.get(str(a)) or {}).get("nb")
            if nb is None:
                nb = [[int(x[2:]), 0] for x in prev_up.get(str(a), "").split(", ") if x.startswith("AS")]
            return a, nb, None

    log("neighbours")
    nbs = {a: (nb, qt) for a, nb, qt in pmap(neighbours, routed)}
    if len(reused["neighbours"]) > MAX_REUSE * max(1, len(routed)):
        raise RuntimeError(f"asn-neighbours failed for {len(reused['neighbours'])} of {len(routed)} ASNs")

    def fingerprint(a):
        """Changes whenever the AS's ROAs or ASPA change (then its publication info is fetched again)."""
        v = sorted((r["prefix"], r["maxLength"], r.get("ta", "")) for r in vrp_by.get(a, []))
        x = sorted(sorted(p) for p in aspa_by.get(a, []))
        return hashlib.sha1(json.dumps([v, x]).encode()).hexdigest()[:16]

    day_no = now.date().toordinal()

    def hosts(a):
        """Per object on the console page: [type, publication host, number of prefixes/providers]."""
        old = prev_asns.get(str(a)) or {}
        try:
            h = get(f"{CONSOLE}/AS{a}.html", as_json=False, tries=3, timeout=60)
        except Exception:
            return a, old.get("pubs") or []
        objs = []
        for row in re.findall(r"<tr>(.*?)</tr>", h, flags=re.S):
            m = re.search(r'<a href="/([^/"]+)/[^"]+\.(roa|asa)\.html"', row)
            if not m:
                continue
            first = re.search(r"<pre>(.*?)</pre>", row, flags=re.S)
            body = re.sub(r"<[^>]+>", " ", first.group(1)) if first else ""
            n = len(re.findall(r"maxlen", body)) if m.group(2) == "roa" else len(re.findall(r"\b(?:AS)?\d+\b", body))
            objs.append([m.group(2), m.group(1), n])
        return a, objs

    # Publication info from the console's per-AS pages. It only changes when the AS's ROAs/ASPA change
    # or its CA moves, so reuse the previous run's result unless the objects changed, plus a staggered
    # refresh of every AS once every PUB_REFRESH_DAYS days (catches CA moves with unchanged ROAs).
    need = [a for a in universe if a in vrp_by or a in aspa_by]
    fps = {a: fingerprint(a) for a in need}
    ca, fetch = {}, []
    for a in need:
        old = prev_asns.get(str(a)) or {}
        if old.get("pubs_fp") == fps[a] and old.get("pubs") is not None and (day_no + a) % PUB_REFRESH_DAYS:
            ca[a] = old["pubs"]
        else:
            fetch.append(a)
    log(f"publication hosts: fetching {len(fetch)} console pages, reusing {len(ca)}")
    ca.update(dict(pmap(hosts, fetch, workers=4)))

    raw = {"meta": {"rpki_buildtime": rpki["metadata"]["buildtime"],
                    "ris_query": next((qt for p, qt in ann.values() if qt), None),
                    "ann_source": ann_source,
                    "nb_query": next((qt for nb, qt in nbs.values() if qt), None),
                    "generated": now.strftime("%Y-%m-%dT%H:%M:%SZ"),
                    "global_vrps": len(rpki["roas"]), "global_aspas": len(rpki.get("aspas", [])),
                    "reused": {k: sorted(v) for k, v in reused.items()},
                    "pub_pages": {"fetched": len(fetch), "reused": len(need) - len(fetch)}},
           "names": {str(a): names.get(str(a), "") for a in set(universe) | {p for v in aspa_by.values() for s in v for p in s}},
           "asns": {}}
    for a in universe:
        prefixes = ann[a][0]
        raw["asns"][str(a)] = {
            "ri": int(a in rir_no), "ip": int(a in ipverse_no),
            "ann": [{"p": p, **rov(idx, p, a)} for p in prefixes],
            "v": [[r["prefix"], r["maxLength"], r.get("ta", "")] for r in vrp_by.get(a, [])],
            "aspa": aspa_by.get(a, []),
            "nb": nbs.get(a, ([], None))[0],
            "ca": sorted({o[1] for o in ca.get(a, [])}),
            "pubs": ca.get(a, []),
            "pubs_fp": fps.get(a),
            "org": orgs.get(a),
        }
    return raw


# ---------------------------------------------------------------- publication points
HOSTED, DELEG_RIR, DELEG_OWN = "Hosted CA at an RIR/NIR", "Delegated CA, published by an RIR", "Delegated CA, own or third-party publication"
PUB_ORDER = {HOSTED: 0, DELEG_RIR: 1, DELEG_OWN: 2}
PUB_HOSTS = {
    "rpki.ripe.net": ("RIPE NCC hosted RPKI", HOSTED),
    "rpki.arin.net": ("ARIN hosted RPKI", HOSTED),
    "rpki.apnic.net": ("APNIC hosted RPKI", HOSTED),
    "rpki.afrinic.net": ("AFRINIC hosted RPKI", HOSTED),
    "repository.lacnic.net": ("LACNIC hosted RPKI", HOSTED),
    "rpki-repo.registro.br": ("NIC.br hosted RPKI (NIR under LACNIC)", HOSTED),
    "rpki-rsync.idnic.net": ("IDNIC hosted RPKI (Indonesian NIR under APNIC)", HOSTED),
    "rpki-repository.nic.ad.jp": ("JPNIC hosted RPKI (NIR under APNIC)", HOSTED),
    "rpki.cnnic.cn": ("CNNIC hosted RPKI (NIR under APNIC)", HOSTED),
    "rpkica.twnic.tw": ("TWNIC hosted RPKI (NIR under APNIC)", HOSTED),
    "rsync.paas.rpki.ripe.net": ("RIPE NCC Publication as a Service", DELEG_RIR),
    "rpki-rps.arin.net": ("ARIN Repository Publication Service", DELEG_RIR),
}


def pub_host(h):
    """(operator/description, model) for a repository host seen in an object's SIA."""
    if h in PUB_HOSTS:
        return PUB_HOSTS[h]
    if h.endswith(".ipxo.com"):
        return ("IPXO (IP leasing platform)", DELEG_OWN)
    return ("Independent publication server", DELEG_OWN)


def publication_table(raw, names):
    agg = {}
    for a, d in raw["asns"].items():
        for typ, host, n in d.get("pubs") or [[("roa"), h, 0] for h in d.get("ca", [])]:
            r = agg.setdefault(host, {"host": host, "operator": pub_host(host)[0], "model": pub_host(host)[1],
                                      "roas": 0, "vrps": 0, "aspas": 0, "_asns": set(), "_by": {}})
            b = r["_by"].setdefault(int(a), [0, 0, 0])   # vrps, roa objects, aspa objects
            if typ == "roa":
                r["roas"] += 1
                r["vrps"] += n
                b[0] += n
                b[1] += 1
            else:
                r["aspas"] += 1
                b[2] += 1
            r["_asns"].add(int(a))
    out = []
    for r in agg.values():
        asns = sorted(r.pop("_asns"))
        by = r.pop("_by")
        r["by_asn"] = [[a, *by[a]] for a in asns]
        r["asns"] = len(asns)
        r["asn_list"] = [f"AS{a} {names.get(str(a), '')}".strip() for a in asns]
        out.append(r)
    out.sort(key=lambda r: (PUB_ORDER[r["model"]], -r["vrps"], r["host"]))
    return out


# ---------------------------------------------------------------- analysis
def analyze(raw, prev_rows):
    A, names = raw["asns"], raw.get("names", {})
    prev = {r["asn"]: r for r in prev_rows}
    N = lambda p: ip.ip_network(p, strict=False)

    def size(n):
        if n.version == 4:
            return n.num_addresses // 256 if n.prefixlen <= 24 else 0
        return n.num_addresses // 2 ** 80 if n.prefixlen <= 48 else 0

    ann = {a: [(N(x["p"]), x) for x in d["ann"]] for a, d in A.items()}
    allann = [(n, int(a)) for a, L in ann.items() for n, _ in L]

    def ca_model(hs):
        return "; ".join(sorted({pub_host(h)[1] for h in hs}, key=lambda m: PUB_ORDER.get(m, 9)))

    rows, F, V, ASP = [], [], [], []

    def add(sev, cat, a, objs, detail, n=None):
        F.append({"id": f"{len(F):04d}-{a}", "severity": sev, "category": cat, "asn": int(a), "name": names.get(a, ""),
                  "count": n if n is not None else len(objs),
                  "objects": ", ".join(objs[:8]) + (f" (+{len(objs) - 8} more)" if len(objs) > 8 else ""),
                  "detail": detail, "v4_24s": 0, "_objs": list(objs)})

    for a, d in A.items():
        L = ann[a]
        ai = int(a)
        nm = names.get(a, "")
        st = collections.Counter(x["s"] for _, x in L)
        v4 = [(n, x) for n, x in L if n.version == 4]
        v6 = [(n, x) for n, x in L if n.version == 6]

        def top(S):
            return [(n, x) for n, x in S if not any(m != n and m.version == n.version and n.subnet_of(m) for m, _ in S)]

        t4, t6 = top(v4), top(v6)
        s4, s6 = sum(size(n) for n, _ in t4), sum(size(n) for n, _ in t6)
        c4 = sum(size(n) for n, x in t4 if x["s"] == "V")
        c6 = sum(size(n) for n, x in t6 if x["s"] == "V")
        vr = [(N(p), ml, ta) for p, ml, ta, *_ in d["v"]]
        wide, loose, l6, mig, unann = [], [], [], [], []
        for n, ml, ta in vr:
            own = [m for m, _ in L if m.version == n.version and (m.subnet_of(n) or n.subnet_of(m))]
            spread = ml - n.prefixlen
            others = []
            if not own:
                others = sorted({o for m, o in allann if o != ai and m.version == n.version and (m.subnet_of(n) or n.subnet_of(m))})
                (mig.append((n, ml, others)) if others else unann.append((n, ml)))
            elif spread > 0:
                inrange = [m for m in own if m.subnet_of(n) and n.prefixlen < m.prefixlen <= ml]
                if len(inrange) < 2 ** (spread + 1) - 2:
                    if n.version == 4:
                        (wide if spread >= 4 else loose).append((n, ml, len(inrange)))
                    elif spread >= 16:
                        l6.append((n, ml, len(inrange)))
            V.append({"asn": ai, "prefix": str(n), "afi": "IPv6" if n.version == 6 else "IPv4", "len": n.prefixlen,
                      "maxlen": ml, "spread": spread, "ta": ta, "unannounced": "no" if own else "yes",
                      "originated_by_other": " ".join(f"AS{o}" for o in others)})
        routed = bool(L)
        if not routed:
            status = "Not routed"
        elif st["V"] == len(L):
            status = "All valid"
        elif st["V"]:
            status = "Partly valid"
        else:
            status = "None valid"
        nb = sorted(d["nb"], key=lambda x: -x[1])
        provs = sorted({p for s in d["aspa"] for p in s})
        unl = [(b, pw) for b, pw in nb if b not in provs] if d["aspa"] else []
        notseen = [p for p in provs if p and p not in {b for b, _ in nb}] if (d["aspa"] and routed) else []
        pv = prev.get(ai, {})
        rows.append({"asn": ai, "name": nm, "routed": "yes" if routed else "no", "roa_status": status,
                     "prefixes_v4": len(v4), "prefixes_v6": len(v6), "valid": st["V"], "invalid": st["I"], "notfound": st["N"],
                     "valid_pct": round(100 * st["V"] / len(L), 1) if L else None,
                     "v4_24s": s4, "v4_valid_24s": c4, "v6_48s": s6, "v6_valid_48s": c6,
                     "cov_v4_pct": round(100 * c4 / s4, 1) if s4 else None,
                     "vrps": len(vr), "wide_maxlen_v4": len(wide), "loose_maxlen_v4": len(loose),
                     "unannounced_vrps": len(unann) + len(mig),
                     "aspa": "yes" if d["aspa"] else "no",
                     "aspa_providers": ", ".join("AS0" if p == 0 else f"AS{p}" for p in provs),
                     "upstreams_seen": ", ".join(f"AS{b}" for b, _ in nb[:6]),
                     "ca_model": ca_model(d["ca"]), "ca_hosts": ";".join(d["ca"]),
                     "vrps_prev": pv.get("vrps"), "aspa_prev": pv.get("aspa"),
                     "in_rir_list": "yes" if d["ri"] else "no",
                     **dict(zip(("org_id", "org_name"), org_key(ai, d.get("org"))))})
        for n, x in L:
            if x["s"] == "I":
                why = "origin AS not in any covering ROA" if x.get("r") == "origin" else "prefix longer than the ROA maxLength"
                add("High", "RPKI-invalid announcement", a,
                    [f"{n} (ROA: {', '.join(f'AS{v[0]} {v[1]}-{v[2]}' for v in x.get('c', [])[:3])})"],
                    f"AS{a} announces {n}, which validates INVALID ({why}). Networks doing ROV drop it — fix the ROA or the announcement.")
        if routed and st["V"] == 0 and st["I"] == 0:
            add("Medium", "Routed with no ROA", a, [str(n) for n, _ in L],
                f"All {len(L)} announcements from AS{a} are RPKI NotFound: route-origin validation gives them no hijack protection.")
        elif routed and st["V"] and st["N"]:
            add("Medium", "Some announcements not covered", a, [str(n) for n, x in L if x["s"] == "N"],
                f"{st['N']} of {len(L)} announcements from AS{a} have no covering ROA (NotFound).")
        f = lambda t: f"{t[0]}→/{t[1]} ({t[2]} announced)"
        if wide:
            add("High", "Wide maxLength (IPv4)", a, [f(t) for t in wide],
                f"ROA maxLength 4+ bits past the prefix while most more-specifics are not announced: a forged-origin more-specific with AS{a} validates and wins on longest match (RFC 9319).")
        if loose:
            add("Medium", "Loose maxLength (IPv4)", a, [f(t) for t in loose],
                "maxLength 1–3 bits past the prefix with unannounced more-specifics in range; tighten to what is announced (RFC 9319).")
        if l6:
            add("Low", "Loose maxLength (IPv6)", a, [f(t) for t in l6],
                "IPv6 maxLength 16+ bits past the prefix (e.g. /32→/48) with most more-specifics unannounced.")
        if mig:
            add("Medium", "ROA for space another AS originates", a,
                [f"{n}-{ml} (now {', '.join('AS' + str(o) for o in os_)})" for n, ml, os_ in mig],
                f"ROAs authorise AS{a} for space that another {C['adj']} AS announces — a typical leftover after a migration. AS{a}, or anyone forging it, stays valid there.")
        if unann:
            add("Low", "ROA for unannounced space", a, [f"{n}-{ml}" for n, ml in unann],
                f"ROAs cover space nobody in {C.get('in', C['name'])} announces. Fine for backup/DDoS-scrubbing; otherwise an AS0 ROA or removal is safer.")
        if d["aspa"]:
            if provs == [0]:
                add("High" if routed and nb else "Info", "ASPA declares no providers (AS0)", a, ["AS0"],
                    "ASPA lists only AS0 (no upstreams)." + (" But this AS is announced via upstreams — its routes are ASPA-invalid wherever ASPA is enforced." if routed and nb else " Good hygiene for an unused ASN."))
            if unl:
                add("Low", "Observed neighbour not in ASPA", a, [f"AS{b} (seen by {pw} RIS peers)" for b, pw in unl],
                    "RIS sees these ASNs directly upstream-side of this AS but they are not in its ASPA. Fine if they are peers; if any is a transit provider, add it or routes via it will fail ASPA checks.")
            if notseen:
                add("Info", "ASPA provider not observed", a, [f"AS{p}" for p in notseen],
                    "Listed as a provider but not seen as a neighbour in RIS today. Fine for backup links; otherwise remove stale entries.")
            ASP.append({"customer": ai, "name": nm, "routed": "yes" if routed else "no",
                        "providers": ", ".join("AS0" if p == 0 else f"AS{p}" for p in provs),
                        "provider_names": "; ".join(f"AS{p} {names.get(str(p), '')}" for p in provs if p),
                        "provider_count": len([p for p in provs if p]),
                        "neighbours_seen": ", ".join(f"AS{b} ({pw})" for b, pw in nb),
                        "unlisted_neighbours": ", ".join(f"AS{b}" for b, _ in unl),
                        "unobserved_providers": ", ".join(f"AS{p}" for p in notseen),
                        "new_since_prev": "yes" if (prev and pv.get("aspa") != "yes") else "no"})
    v4map = {r["asn"]: r["v4_24s"] for r in rows}
    sev = collections.defaultdict(collections.Counter)
    for x in F:
        x["v4_24s"] = v4map[x["asn"]]
        sev[x["asn"]][x["severity"]] += 1
    for r in rows:
        r["high"], r["medium"], r["low"] = sev[r["asn"]]["High"], sev[r["asn"]]["Medium"], sev[r["asn"]]["Low"]
    return rows, V, ASP, F


# ---------------------------------------------------------------- change tracking
STATUS_RANK = {"None valid": 0, "Partly valid": 1, "All valid": 2}
ROV_RANK = {"I": 0, "N": 1, "V": 2}
ROV_NAME = {"V": "Valid", "N": "NotFound", "I": "Invalid"}
DELTA_FIELDS = ["prefixes_v4", "prefixes_v6", "valid", "notfound", "invalid", "valid_pct", "cov_v4_pct", "v4_24s", "v6_48s",
                "vrps", "wide_maxlen_v4", "loose_maxlen_v4", "unannounced_vrps", "high", "medium", "low"]


def make_state(raw, rows, F):
    st = {r["asn"]: {"st": r["roa_status"], "ann": {}, "v": [], "aspa": [], "f": {}} for r in rows}
    for a, d in raw["asns"].items():
        s = st[int(a)]
        s["ann"] = {x["p"]: x["s"] for x in d["ann"]}
        s["v"] = sorted({f"{p}-{ml}" for p, ml, *_ in d["v"]})
        s["aspa"] = sorted({p for x in d["aspa"] for p in x})
        s["nb"] = d["nb"]
        if d.get("pubs_fp"):
            s["pubs"], s["pubs_fp"] = d.get("pubs") or [], d["pubs_fp"]
    for f in F:
        st[f["asn"]]["f"].setdefault(f"{f['severity']}|{f['category']}", []).extend(f["_objs"])
    return {"generated": raw["meta"]["generated"], "rpki_buildtime": raw["meta"]["rpki_buildtime"],
            "asns": {str(k): v for k, v in st.items()}}


def state_from_files(rows, vrps, aspa, findings, meta):
    """Fallback when no state.json exists yet: rebuild what we can from the published files."""
    st = {r["asn"]: {"st": r["roa_status"], "ann": None, "v": [], "aspa": [], "f": {}} for r in rows}
    for v in vrps:
        if v["asn"] in st:
            st[v["asn"]]["v"].append(f"{v['prefix']}-{v['maxlen']}")
    for x in aspa:
        if x["customer"] in st:
            st[x["customer"]]["aspa"] = sorted(int(p[2:]) for p in x["providers"].split(", ") if p.startswith("AS"))
    for f in findings:
        if f["asn"] in st:
            st[f["asn"]]["f"].setdefault(f"{f['severity']}|{f['category']}", []).append(f"__count__{f['count']}")
    return {"generated": meta.get("generated"), "rpki_buildtime": meta.get("rpki_buildtime"),
            "asns": {str(k): v for k, v in st.items()}, "partial": True}


_VOLATILE = re.compile(r" \((?:\d+ announced|seen by \d+ RIS peers)\)")


def _norm(o):
    return _VOLATILE.sub("", o)


def diff_state(prev, cur):
    """Per-ASN list of change events. k: '+', '-' or '~'; g: 1 better, -1 worse, 0 neutral."""
    out = {}
    # (not "C": that name is the country settings, used in the texts below)
    prev_asns, cur_asns = prev["asns"], cur["asns"]
    for a in sorted(set(prev_asns) | set(cur_asns), key=int):
        p, c, ev = prev_asns.get(a), cur_asns.get(a), []
        if p is None:
            ev.append({"k": "+", "g": 0, "c": "asn", "t": f"Newly added to the list of {C['adj']} ASNs"})
            p = {"st": "Not routed", "ann": {}, "v": [], "aspa": [], "f": {}}
        if c is None:
            out[a] = [{"k": "-", "g": 0, "c": "asn", "t": f"No longer in the list of {C['adj']} ASNs"}]
            continue
        if p["st"] != c["st"]:
            ra, rb = STATUS_RANK.get(p["st"]), STATUS_RANK.get(c["st"])
            g = 0 if ra is None or rb is None else (1 if rb > ra else -1)
            ev.append({"k": "~", "g": g, "c": "status", "t": f"Route validity: {p['st']} → {c['st']}"})
        if p["ann"] is not None and c["ann"] is not None:
            for pf in sorted(set(c["ann"]) - set(p["ann"])):
                s = c["ann"][pf]
                ev.append({"k": "+", "g": {"V": 1, "N": 0, "I": -1}[s], "c": "route", "t": f"Now announces {pf} ({ROV_NAME[s]})"})
            for pf in sorted(set(p["ann"]) - set(c["ann"])):
                s = p["ann"][pf]
                ev.append({"k": "-", "g": 1 if s == "I" else 0, "c": "route", "t": f"Stopped announcing {pf} (was {ROV_NAME[s]})"})
            for pf in sorted(set(p["ann"]) & set(c["ann"])):
                a1, b1 = p["ann"][pf], c["ann"][pf]
                if a1 != b1:
                    ev.append({"k": "~", "g": 1 if ROV_RANK[b1] > ROV_RANK[a1] else -1, "c": "route",
                               "t": f"{pf}: {ROV_NAME[a1]} → {ROV_NAME[b1]}"})
        for v in sorted(set(c["v"]) - set(p["v"])):
            pf, ml = v.rsplit("-", 1)
            ev.append({"k": "+", "g": 0, "c": "roa", "t": f"New ROA {pf} maxLength {ml}"})
        for v in sorted(set(p["v"]) - set(c["v"])):
            pf, ml = v.rsplit("-", 1)
            ev.append({"k": "-", "g": 0, "c": "roa", "t": f"ROA removed: {pf} maxLength {ml}"})
        pa, ca_ = set(p["aspa"]), set(c["aspa"])
        if pa != ca_:
            fmt = lambda x: "AS0" if x == 0 else f"AS{x}"
            if not pa:
                ev.append({"k": "+", "g": 1, "c": "aspa", "t": "ASPA published: " + ", ".join(fmt(x) for x in sorted(ca_))})
            elif not ca_:
                ev.append({"k": "-", "g": -1, "c": "aspa", "t": "ASPA removed (was " + ", ".join(fmt(x) for x in sorted(pa)) + ")"})
            else:
                for x in sorted(ca_ - pa):
                    ev.append({"k": "+", "g": 0, "c": "aspa", "t": f"ASPA provider added: {fmt(x)}"})
                for x in sorted(pa - ca_):
                    ev.append({"k": "-", "g": 0, "c": "aspa", "t": f"ASPA provider removed: {fmt(x)}"})
        for key in sorted(set(p["f"]) | set(c["f"])):
            sev, cat = key.split("|", 1)
            bad = sev in ("High", "Medium")
            po, co = p["f"].get(key, []), c["f"].get(key, [])
            partial = any(o.startswith("__count__") for o in po + co)
            if partial:  # objects unknown on one side: compare at category level
                cnt = lambda L: sum(int(o[9:]) if o.startswith("__count__") else 1 for o in L)
                pn = cnt(po)
                if not co:
                    ev.append({"k": "-", "g": 1 if bad else 0, "c": "finding", "t": f"Resolved: {cat} ({sev})"})
                elif not po:
                    ev.append({"k": "+", "g": -1 if bad else 0, "c": "finding", "t": f"New finding: {cat} ({sev})"})
                elif pn != cnt(co):
                    ev.append({"k": "~", "g": (1 if cnt(co) < pn else -1) if bad else 0, "c": "finding",
                               "t": f"{cat} ({sev}): {pn} → {cnt(co)} objects"})
                continue
            pn_, cn_ = {_norm(o) for o in po}, {_norm(o) for o in co}
            for o in [o for o in co if _norm(o) not in pn_]:
                ev.append({"k": "+", "g": -1 if bad else 0, "c": "finding", "t": f"New {sev.lower()} finding — {cat}: {o}"})
            for o in [o for o in po if _norm(o) not in cn_]:
                ev.append({"k": "-", "g": 1 if bad else 0, "c": "finding", "t": f"Resolved {sev.lower()} finding — {cat}: {o}"})
        if ev:
            out[a] = ev
    return out


def attach_changes(rows, F, ASP, events, prev_rows, prev_state, cur_state):
    prev = {r["asn"]: r for r in prev_rows}
    for r in rows:
        pv = prev.get(r["asn"])
        for k in DELTA_FIELDS:
            a, b = (pv or {}).get(k), r.get(k)
            r["d_" + k] = round(b - a, 1) if isinstance(a, (int, float)) and isinstance(b, (int, float)) and b != a else None
        r["status_prev"] = (pv or {}).get("roa_status")
        ev = events.get(str(r["asn"]), [])
        r["changes"] = ev[:60]
        r["changes_more"] = max(0, len(ev) - 60)
        r["chg_plus"] = sum(e["k"] == "+" for e in ev)
        r["chg_minus"] = sum(e["k"] == "-" for e in ev)
        r["chg_other"] = sum(e["k"] == "~" for e in ev)
        r["chg_total"] = len(ev)
        r["chg_good"] = sum(e["g"] > 0 for e in ev)
        r["chg_bad"] = sum(e["g"] < 0 for e in ev)
    pf = prev_state["asns"] if prev_state else {}
    for f in F:
        key = f"{f['severity']}|{f['category']}"
        po = pf.get(str(f["asn"]), {}).get("f", {}).get(key)
        if not prev_state:
            f["is_new"] = "no"
        elif po is None:
            f["is_new"] = "yes"
        elif any(o.startswith("__count__") for o in po):
            f["is_new"] = "no"
        else:
            pn_ = {_norm(o) for o in po}
            f["is_new"] = "yes" if any(_norm(o) not in pn_ for o in f["_objs"]) else "no"
    pa = {int(a): set(s["aspa"]) for a, s in pf.items()}
    for x in ASP:
        ev = [e for e in events.get(str(x["customer"]), []) if e["c"] == "aspa"]
        x["changes"] = ev
        x["chg_total"] = len(ev)
    flat = []
    names = {r["asn"]: r["name"] for r in rows} | {r["asn"]: r["name"] for r in prev_rows if r["asn"] not in {x["asn"] for x in rows}}
    order = {"status": 0, "route": 1, "finding": 2, "aspa": 3, "roa": 4, "asn": 5}
    for a, ev in events.items():
        for i, e in enumerate(ev):
            flat.append({"id": f"{a}-{i}", "asn": int(a), "name": names.get(int(a), ""), "kind": e["k"], "good": e["g"],
                         "area": {"status": "Route validity", "route": "Announcement", "finding": "Finding", "aspa": "ASPA",
                                  "roa": "ROA", "asn": "ASN list"}[e["c"]], "text": e["t"], "_o": order[e["c"]]})
    flat.sort(key=lambda e: (-abs(e["good"]), e["_o"], e["asn"]))
    for e in flat:
        del e["_o"]
    return flat


def sources():
    return [
    {"name": "rpki-client console", "url": "https://console.rpki-client.org/", "what": "All validated ROAs (VRPs) and ASPAs from the five RIR trust anchors (rpki.json), plus each ASN's object page, used for where the objects are published.", "time": "rpki_buildtime"},
    {"name": "RIPE RIS whois dumps", "url": "https://ris.ripe.net/docs/ris-whois/", "what": "Exact prefixes each ASN announces: every route the RIPE RIS route collectors see, counting routes seen by at least 10 RIS peers. Two files per run, shared by all countries (RIPEstat announced-prefixes is the fallback).", "time": "ris_query"},
    {"name": "RIPEstat asn-neighbours", "url": "https://stat.ripe.net/docs/data-api/api-endpoints/asn-neighbours", "what": "Neighbours seen on the upstream side of each routed ASN in RIS AS paths, compared with ASPA provider sets.", "time": "nb_query"},
    {"name": "RIPEstat country-resource-list", "url": "https://stat.ripe.net/docs/data-api/api-endpoints/country-resource-list", "what": f"ASNs that RIPE NCC has delegated to {C.get('in', C['name'])} ({CC}).", "time": None},
    {"name": "RIPE Database (aut-num and organisation)", "url": "https://ftp.ripe.net/ripe/dbase/split/", "what": "Which organisation holds each ASN (the org: attribute of its aut-num object) and the organisation's name, used to count the organisations behind the ASNs. Two public files per run, shared by all countries; organisation objects with the same name count as one organisation.", "time": None},
    {"name": "ipverse asn-info", "url": "https://github.com/ipverse/asn-info", "what": f"Network names for every ASN, and ASNs whose registry country is {CC} (added to the RIPE NCC list).", "time": None},
    ]

LOG_DAYS = 30


def local_date(ts):
    """Calendar date of a UTC timestamp in the country's time zone."""
    t = dt.datetime.strptime(ts[:19], "%Y-%m-%dT%H:%M:%S").replace(tzinfo=dt.timezone.utc)
    try:
        from zoneinfo import ZoneInfo
        t = t.astimezone(ZoneInfo(C["tz"]))
    except Exception:
        pass
    return t.strftime("%Y-%m-%d")


def update_changes_log(log, generated, prev_generated, detail, events, days=LOG_DAYS):
    """Rolling log: one entry per run, each with the changes since the run before it; keeps `days` calendar days."""
    runs = [r for r in log.get("runs", []) if r["generated"] != generated]
    runs.append({"date": local_date(generated), "generated": generated, "prev_generated": prev_generated,
                 "detail": detail, "events": events})
    runs.sort(key=lambda r: r["generated"])
    cutoff = (dt.datetime.strptime(local_date(generated), "%Y-%m-%d") - dt.timedelta(days=days - 1)).strftime("%Y-%m-%d")
    return {"days": days, "runs": [r for r in runs if r["date"] >= cutoff]}


def headline(rows, F, raw):
    R = [r for r in rows if r["routed"] == "yes"]
    s = lambda k: sum(r[k] or 0 for r in R)
    return {"date": raw["meta"]["generated"][:10], "rpki_buildtime": raw["meta"]["rpki_buildtime"],
            "registered": len(rows), "routed": len(R),
            "all_valid": sum(r["roa_status"] == "All valid" for r in R),
            "partly_valid": sum(r["roa_status"] == "Partly valid" for r in R),
            "none_valid": sum(r["roa_status"] == "None valid" for r in R),
            "valid": s("valid"), "invalid": s("invalid"), "notfound": s("notfound"),
            "v4_valid_pct": round(100 * s("v4_valid_24s") / max(1, s("v4_24s")), 2),
            "v6_valid_pct": round(100 * s("v6_valid_48s") / max(1, s("v6_48s")), 2),
            "aspa": sum(r["aspa"] == "yes" for r in rows), "aspa_routed": sum(r["aspa"] == "yes" for r in R),
            "high": sum(f["severity"] == "High" for f in F),
            "high_routed": sum(f["severity"] == "High" and f["asn"] in {r["asn"] for r in R} for f in F),
            **org_counts(rows, R)}


def org_counts(rows, R):
    """How many organisations hold the ASNs, and how many hold more than one (all / routed)."""
    reg = collections.Counter(r.get("org_id") or f"AS{r['asn']}" for r in rows)
    rt = collections.Counter(r.get("org_id") or f"AS{r['asn']}" for r in R)
    return {"orgs": len(reg), "orgs_routed": len(rt),
            "multi_orgs": sum(n > 1 for n in reg.values()), "multi_orgs_routed": sum(n > 1 for n in rt.values()),
            "multi_asns": sum(n for n in reg.values() if n > 1), "multi_asns_routed": sum(n for n in rt.values() if n > 1),
            "no_org": sum(not r.get("org_name") for r in rows)}


def org_table(rows):
    """Organisations holding more than one of the country's ASNs, largest first."""
    by = collections.defaultdict(list)
    for r in rows:
        if r.get("org_name"):
            by[r["org_id"]].append(r)
    out = []
    for k, rs in by.items():
        if len(rs) < 2:
            continue
        R = [r for r in rs if r["routed"] == "yes"]
        out.append({"org_id": k, "name": rs[0]["org_name"], "registered": len(rs), "routed": len(R),
                    "all_valid": sum(r["roa_status"] == "All valid" for r in R),
                    "aspa": sum(r["aspa"] == "yes" for r in R),
                    "v4_24s": sum(r["v4_24s"] or 0 for r in R),
                    "asns": [{"asn": r["asn"], "name": r["name"], "routed": r["routed"], "roa_status": r["roa_status"],
                              "aspa": r["aspa"]} for r in sorted(rs, key=lambda r: (r["routed"] != "yes", r["asn"]))]})
    return sorted(out, key=lambda o: (-o["routed"], -o["registered"], o["name"].casefold()))


def main():
    t0 = time.time()
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", required=True)
    ap.add_argument("--country", default="NO", choices=sorted(COUNTRIES))
    ap.add_argument("--rpki-file", help="cache for rpki.json, shared between countries in one run")
    ap.add_argument("--asinfo-file", help="cache for the ipverse as.csv, shared between countries in one run")
    ap.add_argument("--ris-file", help="cache for the parsed RIS whois dumps, shared between countries in one run")
    ap.add_argument("--org-file", help="cache for the RIPE Database organisations, shared between countries in one run")
    ap.add_argument("--from-raw")
    ap.add_argument("--save-raw")
    args = ap.parse_args()
    global CC, C
    CC, C = args.country, COUNTRIES[args.country]
    px = CC.lower() + "_"
    os.makedirs(args.out, exist_ok=True)
    rd = lambda name, default: json.load(open(os.path.join(args.out, name))) if os.path.exists(os.path.join(args.out, name)) else default
    prev_rows = rd(px + "asns_rpki.json", [])
    prev_meta = rd("meta.json", {})
    prev_state = rd("state.json", None)
    raw = json.load(open(args.from_raw)) if args.from_raw else collect(prev_rows, prev_state, args.rpki_file, args.asinfo_file, args.ris_file, args.org_file)
    if args.save_raw:
        json.dump(raw, open(args.save_raw, "w"))
    if prev_state is None and prev_rows:
        prev_state = state_from_files(prev_rows, rd(px + "vrps.json", []), rd(px + "aspa.json", []), rd(px + "findings.json", []), prev_meta)
    rows, V, ASP, F = analyze(raw, prev_rows)
    # sanity guard: refuse to overwrite good data with an obviously broken run
    # (scaled to the previous run, so it works for small and large countries alike)
    routed = sum(r["routed"] == "yes" for r in rows)
    prev_routed = sum(r["routed"] == "yes" for r in prev_rows)
    prev_vrps = (prev_meta.get("headline") or {}).get("vrps") or len(rd(px + "vrps.json", []))
    if routed < max(10, 0.7 * prev_routed) or len(V) < max(20, 0.7 * prev_vrps):  # low floors so small countries (Iceland) pass
        log(f"sanity check failed (routed={routed} vs {prev_routed}, vrps={len(V)} vs {prev_vrps}); keeping previous data")
        sys.exit(1)
    dump = lambda name, obj: json.dump(obj, open(os.path.join(args.out, name), "w"), separators=(",", ":"), ensure_ascii=False)
    cur_state = make_state(raw, rows, F)
    events = diff_state(prev_state, cur_state) if prev_state else {}
    changes = attach_changes(rows, F, ASP, events, prev_rows, prev_state, cur_state)
    for f in F:
        del f["_objs"]
    dump(px + "asns_rpki.json", rows)
    dump(px + "vrps.json", V)
    dump(px + "aspa.json", ASP)
    dump(px + "findings.json", F)
    dump(px + "changes.json", changes)
    dump(px + "publication.json", publication_table(raw, raw.get("names", {})))
    dump(px + "orgs.json", org_table(rows))
    chglog = update_changes_log(rd("changes_log.json", {"runs": []}), raw["meta"]["generated"],
                             (prev_state or {}).get("generated"),
                             "partial" if (prev_state or {}).get("partial") else "full", changes) if prev_state else rd("changes_log.json", {"runs": []})
    dump("changes_log.json", chglog)
    dump("state.json", cur_state)
    h = headline(rows, F, raw)
    hist_path = os.path.join(args.out, "history.json")
    hist = json.load(open(hist_path)) if os.path.exists(hist_path) else []
    hist = [x for x in hist if x["date"] != h["date"]] + [h]
    hist.sort(key=lambda x: x["date"])
    dump("history.json", hist)
    dump("meta.json", {**raw["meta"], "headline": h,
                       "prev_generated": (prev_state or {}).get("generated"),
                       "prev_rpki_buildtime": (prev_state or {}).get("rpki_buildtime"),
                       "prev_headline": prev_meta.get("headline"),
                       "changes_detail": "partial" if (prev_state or {}).get("partial") else ("full" if prev_state else "none"),
                       "country": {"code": CC, **C}, "sources": sources(),
                       # what this country's update cost the data sources (shared downloads are counted
                       # once, in the country that fetched them; the others read the run's cached copy)
                       "traffic": {"hosts": TRAFFIC, "requests": sum(t["requests"] for t in TRAFFIC.values()),
                                   "bytes": sum(t["bytes"] for t in TRAFFIC.values()),
                                   "seconds": round(time.time() - t0)} if not args.from_raw else None})
    log("done:", h)
    log("traffic:", json.dumps(TRAFFIC))


if __name__ == "__main__":
    main()
