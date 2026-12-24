#!/usr/bin/env python3
"""ROV impact for one country: which RPKI-invalid routes networks doing route origin validation
drop, what is left when they do, who holds the addresses, and which known websites live there.

PREVIEW FEATURE, kept apart from the daily update on purpose: nothing else imports this file.
To remove it, delete scripts/rov_impact.py, site/rov-impact.html,
.github/workflows/rov-impact.yml and docs/preview/ (see "ROV impact preview" in README.md).

An invalid route is listed when its origin is one of the country's ASNs, or when the addresses
are delegated to the country by RIPE NCC whoever announces them. For each, the full RIS table
tells what a network that drops the invalid route still has:
  dark    no other usable route: the addresses become unreachable
  other   the best remaining route leads to a different AS: may reach the wrong network
  same    the best remaining route leads to the same AS: should stay reachable

Usage: python scripts/rov_impact.py --country NO --out docs/preview/rov-impact [--no-websites]
"""
import argparse
import asyncio
import collections
import csv
import gzip
import io
import ipaddress as ip
import json
import os
import random
import re
import socket
import statistics
import struct
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import build_data as B  # noqa: E402  (get(), rov(), RIS and size-cap helpers)
from countries import COUNTRIES, data_dir  # noqa: E402

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
ROUTE_PEERS = 10      # a remaining route must be seen by this many RIS peers to count as usable
INVALID_PEERS = 3     # invalid routes are listed from this many peers: ROV itself hides them from many
MAX_ADDR = 4096       # IPv4 addresses looked up one by one (reverse DNS, Shodan) per prefix
BRREG = "https://data.brreg.no/enhetsregisteret/api/enheter/lastned/csv"
WEB_PORTS = {80, 443, 8080, 8443}
log = B.log


# ---------------------------------------------------------------- routes
def load_table():
    """Every route RIS sees now: [(prefix, origin, peers)], and the dumps' time."""
    out, times = [], []
    for url in B.RIS_DUMPS:
        req = urllib.request.Request(url, headers={"User-Agent": B.UA})
        with urllib.request.urlopen(req, timeout=600) as r:
            raw = r.read(B.MAX_WIRE + 1)
            lm = r.headers.get("Last-Modified")
        B._count(url, len(raw))
        if len(raw) > B.MAX_WIRE:
            raise B.TooLarge(url)
        if lm:
            times.append(B.email.utils.parsedate_to_datetime(lm).astimezone(B.dt.timezone.utc))
        for line in B._gunzip(raw, B.MAX_BODY).decode("utf-8", "replace").splitlines():
            if not line or line[0] == "%":
                continue
            p = line.split()
            if len(p) < 3 or not p[2].isdigit() or p[1] in ("0.0.0.0/0", "::/0"):
                continue
            for a in re.findall(r"\d+", p[0]):
                out.append((p[1], int(a), int(p[2])))
    if len(out) < 500000:
        raise RuntimeError("RIS dumps look truncated")
    when = min(times) if times else B.dt.datetime.now(B.dt.timezone.utc)
    return out, when.strftime("%Y-%m-%dT%H:%M:%SZ")


def country_space(cc):
    """Address space RIPE NCC has delegated to the country, as sorted integer ranges per version."""
    j = B.get(f"{B.RIPESTAT}/country-resource-list/data.json?resource={cc}&v4_format=prefix&sourceapp={B.SOURCEAPP}")
    out = {4: [], 6: []}
    for v, key in ((4, "ipv4"), (6, "ipv6")):
        for s in j["data"]["resources"].get(key, []):
            if "-" in s:
                a, b = (int(ip.ip_address(x.strip())) for x in s.split("-"))
            else:
                n = ip.ip_network(s, strict=False)
                a, b = int(n.network_address), int(n.broadcast_address)
            out[v].append((a, b))
        out[v].sort()
    return out


def in_space(space, net):
    import bisect
    r = space[net.version]
    a, b = int(net.network_address), int(net.broadcast_address)
    i = bisect.bisect_right(r, (a, float("inf"))) - 1
    return i >= 0 and r[i][0] <= a and b <= r[i][1]


def find_invalid(table, idx, asns, space):
    """The country's invalid routes. Coverage by any ROA is a cheap pre-check before full ROV."""
    out = []
    for p, o, n in table:
        if n < INVALID_PEERS:
            continue
        mine = o in asns
        if not mine:
            # quick reject on the leading digits is not worth it: ip_network is only built when needed
            net = ip.ip_network(p, strict=False)
            if not in_space(space, net):
                continue
        r = B.rov(idx, p, o)
        if r["s"] == "I":
            net = ip.ip_network(p, strict=False)
            out.append({"net": net, "prefix": str(net), "origin": o, "peers": n, "why": r["r"], "roas": r["c"],
                        "asn_in_country": mine, "space_in_country": in_space(space, net)})
    return out


def remaining(inv, table, idx):
    """For each invalid route: what a network doing ROV still has for these addresses."""
    want_less = collections.defaultdict(set)   # (version, plen, network int) -> candidate indexes
    lens = collections.defaultdict(set)
    for i, c in enumerate(inv):
        n = c["net"]
        bits = n.max_prefixlen
        for L in range(1, n.prefixlen + 1):
            want_less[(n.version, L, int(n.network_address) >> (bits - L))].add(i)
        lens[n.version].add(n.prefixlen)
    exact = collections.defaultdict(list)
    for i, c in enumerate(inv):
        n = c["net"]
        exact[(n.version, n.prefixlen, int(n.network_address) >> (n.max_prefixlen - n.prefixlen))].append(i)
        c["less"], c["more"] = [], []
    for p, o, peers in table:
        if peers < ROUTE_PEERS:
            continue
        v = 6 if ":" in p else 4
        addr, _, L = p.partition("/")
        L = int(L)
        fam = B.ip.IPv6Address if v == 6 else B.ip.IPv4Address
        bits = 128 if v == 6 else 32
        # cheap test before building objects: does any candidate length match?
        a = int(fam(addr))
        hit = want_less.get((v, L, a >> (bits - L)))
        if hit:
            s = B.rov(idx, p, o)["s"]
            if s != "I":
                for i in hit:
                    inv[i]["less"].append({"prefix": p, "origin": o, "state": s, "peers": peers})
        for CL in lens[v]:
            if L > CL:
                for i in exact.get((v, CL, a >> (bits - CL)), ()):
                    s = B.rov(idx, p, o)["s"]
                    if s != "I":
                        inv[i]["more"].append({"prefix": p, "origin": o, "state": s, "peers": peers})
    for c in inv:
        n = c["net"]
        part = ip.collapse_addresses(ip.ip_network(m["prefix"], strict=False) for m in c["more"])
        c["more_cover"] = round(100 * sum(x.num_addresses for x in part) / n.num_addresses, 1)
        # longest prefix wins; same length: a valid route before an unknown one, then most peers
        c["less"].sort(key=lambda r: (-int(r["prefix"].split("/")[1]), r["state"] != "V", -r["peers"]))
        best = c["less"][0] if c["less"] else None
        if best:
            L = best["prefix"].split("/")[1]
            ties = [r for r in c["less"] if r["prefix"].split("/")[1] == L]
            same = [r for r in ties if r["origin"] == c["origin"]]
            c["fallback"] = same[0] if same else best
            c["impact"] = "same" if same else "other"
        elif c["more_cover"] >= 100:
            c["fallback"] = max(c["more"], key=lambda r: r["peers"])
            c["impact"] = "same" if {m["origin"] for m in c["more"]} == {c["origin"]} else "other"
        else:
            c["fallback"], c["impact"] = None, "dark"


# ---------------------------------------------------------------- who holds the addresses
_ORG = {}


def _attrs(obj):
    out = collections.defaultdict(list)
    for a in obj.get("attributes", {}).get("attribute", []):
        out[a["name"]].append(a.get("value", ""))
    return out


def org_name(handle):
    if handle not in _ORG:
        try:
            j = B.get(f"https://rest.db.ripe.net/ripe/organisation/{urllib.parse.quote(handle)}.json", tries=3, timeout=60)
            _ORG[handle] = _attrs(j["objects"]["object"][0])["org-name"][0]
        except Exception as e:
            log("organisation", handle, "failed:", e)
            _ORG[handle] = None
    return _ORG[handle]


def ripe_holder(net):
    """Registration objects around the prefix, most specific first (organisations only: contact
    persons are neither requested nor stored)."""
    kind = "inetnum" if net.version == 4 else "inet6num"
    q = urllib.parse.urlencode([("query-string", str(net)), ("type-filter", kind), ("flags", "all-less"), ("flags", "no-referenced"), ("source", "ripe")])
    j = B.get(f"https://rest.db.ripe.net/search.json?{q}", tries=3, timeout=60)
    out = []
    for o in j.get("objects", {}).get("object", []):
        if o.get("type") != kind:
            continue
        a = _attrs(o)
        rng, name = a[kind][0], (a["netname"] or [""])[0]
        if "NON-RIPE-NCC" in name or name.startswith("IANA") or name.startswith("EU-ZZ") or rng.startswith("0.0.0.0") or rng == "::/0":
            continue
        if "-" in rng:
            lo, hi = (int(ip.ip_address(x.strip())) for x in rng.split("-"))
            size = hi - lo + 1
            nets = [str(x) for x in ip.summarize_address_range(ip.ip_address(lo), ip.ip_address(hi))]
            rng = nets[0] if len(nets) == 1 else rng
        else:
            size = ip.ip_network(rng, strict=False).num_addresses
        org = org_name(a["org"][0]) if a["org"] else None
        out.append({"range": rng, "size": size, "netname": name, "org": org, "descr": a["descr"][:2],
                    "country": (a["country"] or [None])[0], "status": (a["status"] or [""])[0]})
    return sorted(out, key=lambda x: x["size"])


def rdap_holder(net):
    """Organisation responsible for address space registered outside the RIPE region (RDAP)."""
    j = B.get(f"https://rdap.arin.net/registry/ip/{net}", tries=3, timeout=60)
    found = []

    def walk(ents, depth=0):
        for e in ents or []:
            v = {x[0]: x[3] for x in (e.get("vcardArray") or [None, []])[1]}
            if v.get("fn") and v.get("kind", "org") != "individual":
                found.append(("registrant" not in e.get("roles", []), depth, v["fn"]))
            walk(e.get("entities"), depth + 1)
    walk(j.get("entities"))
    log("  RDAP", net, j.get("name"), j.get("startAddress"), j.get("endAddress"), "parent", j.get("parentHandle"), sorted(found)[:4])
    rng = None
    if j.get("startAddress") and j.get("endAddress"):
        rng = ", ".join(str(x) for x in ip.summarize_address_range(ip.ip_address(j["startAddress"]), ip.ip_address(j["endAddress"])))
    org = min(found)[2] if found else j.get("name")
    parent = next((n for r, _, n in sorted(found, key=lambda x: (x[0], x[1])) if not r and n != org), None)
    return {"holder": org, "parent": parent, "netname": j.get("name"), "range": rng, "country": j.get("country")}


def add_holder(c):
    c["holder"] = c["allocation"] = None
    try:
        objs = ripe_holder(c["net"])
        if objs:
            o = objs[0]
            name = o["org"] or (o["descr"][0] if o["descr"] else None) or o["netname"]
            c["holder"] = {"name": name, "netname": o["netname"], "range": o["range"], "country": o["country"], "registry": "RIPE Database"}
            up = next((x for x in objs if x["org"] and x["org"] != name and ("ALLOCATED" in x["status"] or "PI" in x["status"] or "AGGREGATED" in x["status"])), None)
            if up:
                c["allocation"] = {"name": up["org"], "range": up["range"], "status": up["status"]}
            return
        r = rdap_holder(c["net"])
        c["holder"] = {"name": r["holder"], "netname": r["netname"], "range": r["range"], "country": r["country"], "registry": "ARIN"}
        if r["parent"]:
            c["allocation"] = {"name": r["parent"], "range": None, "status": "RDAP"}
    except Exception as e:
        log("holder", c["prefix"], "failed:", e)


# ---------------------------------------------------------------- DNS (small asyncio stub client)
QT = {"A": 1, "PTR": 12, "AAAA": 28}


def dns_query(name, qtype, qid):
    q = b"".join(bytes([len(x)]) + x for x in name.encode("ascii").split(b".") if x) + b"\0"
    return struct.pack(">HHHHHH", qid, 0x0100, 1, 0, 0, 0) + q + struct.pack(">HH", QT[qtype], 1)


def _name(b, i, depth=0):
    out, end = [], None
    while True:
        n = b[i]
        if n == 0:
            return ".".join(out), (end or i + 1)
        if n & 0xC0:
            if depth > 20:
                raise ValueError("compression loop")
            end = end or i + 2
            rest, _ = _name(b, ((n & 0x3F) << 8) | b[i + 1], depth + 1)
            return ".".join(out + ([rest] if rest else [])), end
        out.append(b[i + 1:i + 1 + n].decode("ascii", "replace"))
        i += n + 1


def dns_answers(b):
    """(rcode, [values]) for the A/AAAA/PTR records in a reply."""
    _, flags, qd, an, _, _ = struct.unpack(">HHHHHH", b[:12])
    i = 12
    for _ in range(qd):
        _, i = _name(b, i)
        i += 4
    out = []
    for _ in range(an):
        _, i = _name(b, i)
        t, _, _, n = struct.unpack(">HHIH", b[i:i + 10])
        i += 10
        if t in (1, 28):
            out.append(str(ip.ip_address(b[i:i + n])))
        elif t == 12:
            out.append(_name(b, i)[0].lower())
        i += n
    return flags & 15, out


class Resolver(asyncio.DatagramProtocol):
    def __init__(self):
        self.wait = {}

    def connection_made(self, tr):
        self.tr = tr

    def datagram_received(self, data, addr):
        if len(data) >= 12:
            f = self.wait.get(struct.unpack(">H", data[:2])[0])
            if f and not f.done():
                f.set_result(data)

    def error_received(self, exc):
        pass

    async def ask(self, name, qtype, timeout, tries=2):
        for _ in range(tries):
            qid = random.randrange(65536)
            while qid in self.wait:
                qid = random.randrange(65536)
            f = self.wait[qid] = asyncio.get_running_loop().create_future()
            try:
                self.tr.sendto(dns_query(name, qtype, qid))
                return dns_answers(await asyncio.wait_for(f, timeout))
            except (asyncio.TimeoutError, ValueError, IndexError, struct.error, UnicodeError):
                pass
            finally:
                self.wait.pop(qid, None)
        return None, []


def system_resolver():
    """The machine's own upstream resolver (not a public one)."""
    for f in ("/run/systemd/resolve/resolv.conf", "/etc/resolv.conf"):
        if os.path.exists(f):
            for line in open(f):
                m = re.match(r"nameserver\s+(\d+\.\d+\.\d+\.\d+)", line)
                if m:
                    return m.group(1)
    return "127.0.0.1"


def resolve_all(questions, server, concurrency=400, timeout=8, qps=400):
    """{(name, type): [values]} for many questions, through one resolver at a capped rate. Gives up
    if most of the first questions go unanswered, so a struggling resolver is not hammered."""
    out, stats = {}, collections.Counter()

    async def run():
        loop = asyncio.get_running_loop()
        tr, r = await loop.create_datagram_endpoint(Resolver, remote_addr=(server, 53))
        tr.get_extra_info("socket").setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4 << 20)
        it, t0 = iter(questions), time.time()

        slot = [time.monotonic()]

        async def worker():
            for name, t in it:
                if stats["asked"] >= 3000 and stats["timeout"] > 0.6 * stats["asked"]:
                    stats["gave_up"] = 1
                    return
                slot[0] = max(slot[0] + 1 / qps, time.monotonic())
                await asyncio.sleep(slot[0] - time.monotonic())
                rc, vals = await r.ask(name, t, timeout)
                stats["asked"] += 1
                stats["timeout" if rc is None else "answered"] += 1
                if vals:
                    out[(name, t)] = vals
                if stats["asked"] % 50000 == 0:
                    log(f"  dns {stats['asked']} asked, {stats['timeout']} timeouts, {time.time() - t0:.0f} s")
        await asyncio.gather(*(worker() for _ in range(concurrency)))
        tr.close()
    asyncio.run(run())
    return out, stats


# ---------------------------------------------------------------- websites
HOST = re.compile(r"^(?=.{4,253}$)([a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{1,62}$")


def host_of(url):
    """'https://Www.Example.no/path' -> 'www.example.no' (None if it is not a usable host name)."""
    s = (url or "").strip().lower()
    s = re.sub(r"^[a-z]+:/*", "", s)
    s = re.split(r"[/?#\s,;:]", s, maxsplit=1)[0].split("@")[-1].strip(".")
    try:
        s = s.encode("idna").decode("ascii")
    except UnicodeError:
        return None
    return s if HOST.match(s) else None


def brreg_sites():
    """{host: [(organisation number, name or None)]} from the Norwegian register of organisations.
    Names of sole proprietors (ENK) are left out: they are usually a person's name."""
    req = urllib.request.Request(BRREG, headers={"User-Agent": B.UA})
    sites, n = collections.defaultdict(list), 0
    with urllib.request.urlopen(req, timeout=900) as r:
        head = r.read(2)

        class Raw(io.RawIOBase):
            total, buf = 2, head

            def readable(self):
                return True

            def readinto(self, b):
                d = self.buf or r.read(len(b))
                d, self.buf = d[:len(b)], d[len(b):] if self.buf else b""
                self.total += len(d)
                if self.total > 1 << 30:
                    raise B.TooLarge(BRREG)
                b[:len(d)] = d
                return len(d)
        raw = Raw()
        f = io.BufferedReader(raw, 1 << 20)
        f = gzip.GzipFile(fileobj=f) if head == b"\x1f\x8b" else f
        text = io.TextIOWrapper(f, encoding="utf-8-sig", errors="replace", newline="")
        first = text.readline()
        delim = ";" if first.count(";") > first.count(",") else ","
        cols = next(csv.reader([first], delimiter=delim))
        i_nr, i_name, i_web = cols.index("organisasjonsnummer"), cols.index("navn"), cols.index("hjemmeside")
        i_form = next(i for i, c in enumerate(cols) if c.lower() in ("organisasjonsform.kode", "organisasjonsform_kode", "organisasjonsform"))
        for row in csv.reader(text, delimiter=delim):
            n += 1
            if len(row) > max(i_nr, i_name, i_web, i_form) and row[i_web]:
                h = host_of(row[i_web])
                if h:
                    sites[h].append((row[i_nr], None if row[i_form] == "ENK" else row[i_name]))
        B._count(BRREG, raw.total)
    log(f"Brreg: {n} organisations, {sum(map(len, sites.values()))} with a website, {len(sites)} hosts")
    if n < 500000:
        raise RuntimeError(f"Brreg file looks truncated ({n} rows)")
    return sites


def other(h):
    return h[4:] if h.startswith("www.") else "www." + h


# Dynamic DNS and home-server names: usually a private person's connection, never published here
DYNDNS = re.compile(r"(^|\.)(duckdns\.org|no-ip\.\w+|noip\.\w+|ddns\.\w+|dyndns\.\w+|dynu\.\w+|dynv6\.net|freeddns\.org|hopto\.org|zapto\.org|"
                    r"sytes\.net|servebeer\.com|myftp\.\w+|afraid\.org|mooo\.com|synology\.me|myds\.me|diskstation\.me|dscloud\.\w+|"
                    r"myqnapcloud\.com|mycloudnas\.com|asuscomm\.com|tplinkdns\.com|mynetgear\.com|mywire\.org|homeip\.net|homelinux\.\w+|"
                    r"dnsalias\.\w+|plex\.direct|sn\.mynetname\.net|nsupdate\.info|dedyn\.io|keenetic\.\w+|remotewd\.com|ui\.direct)$")


def generic(h, addr):
    """Machine names such as 185-161-56-7.static.example.no say nothing about what is hosted."""
    if DYNDNS.search(h):
        return True
    o = addr.split(".")
    digits = re.findall(r"\d+", h)
    if sum(x in digits for x in o) >= 2 or re.search(r"\d{9,12}", h):
        return True
    return bool(re.search(r"(^|[.-])(static|dyn|dynamic|dhcp|pool|cust|customer|client|clients|host|ppp|dsl|ftth|unassigned|unused|reserved|in-addr)\d*([.-]|$)", h))


def websites(inv, server, use):
    """Fill c['sites'] and c['hosts'] for every invalid prefix; returns the state of each source."""
    nets = [c["net"] for c in inv]
    has6 = any(n.version == 6 for n in nets)
    found = [collections.defaultdict(lambda: {"ips": set(), "src": set(), "orgs": []}) for _ in inv]
    status, owners = {}, {}

    def owner(h):
        """Organisations that registered a parent domain (da.example.no -> www.example.no)."""
        parts = h.split(".")
        for i in range(1, len(parts) - 1):
            d = ".".join(parts[i:])
            if owners.get(d) or owners.get("www." + d):
                return owners.get(d) or owners["www." + d]
        return []

    def place(addr):
        a = ip.ip_address(addr)
        return [i for i, n in enumerate(nets) if n.version == a.version and a in n]

    if "brreg" in use:
        try:
            owners = sites = brreg_sites()
            names = list(sites)
            random.shuffle(names)          # spread the load over the authoritative servers
            bulk = {}
            ans, st = resolve_all(((h, "A") for h in names), server, **bulk)
            log("  first pass:", len(ans), "found;", dict(st))
            # with or without www., for names that gave nothing
            ans2, st2 = resolve_all(((other(h), "A") for h in names if (h, "A") not in ans), server, **bulk)
            log("  www/bare pass:", len(ans2), "found;", dict(st2))
            ans6 = {}
            if has6:
                ans6, st6 = resolve_all(((h, "AAAA") for h, _ in [*ans, *ans2]), server, **bulk)
                log("  IPv6 pass:", len(ans6), "found;", dict(st6))
            for src in (ans, ans2, ans6):
                for (h, _), vals in src.items():
                    o = sites.get(h) or sites.get(other(h)) or []
                    for v in vals:
                        for i in place(v):
                            e = found[i][h]
                            e["ips"].add(v)
                            e["src"].add("brreg")
                            e["orgs"] = o
            if st["gave_up"] or st2["gave_up"]:
                raise RuntimeError("the DNS resolver did not keep up")
            ok = len({h for h, _ in ans} | {other(h) for h, _ in ans2})
            status["brreg"] = {"ok": True, "hosts": len(names), "resolved": ok, "timeouts": st["timeout"] + st2["timeout"]}
        except Exception as e:
            log("Brreg failed:", repr(e))
            status["brreg"] = {"ok": False, "error": str(e)[:200]}

    addrs = [(i, str(a)) for i, n in enumerate(nets) if n.version == 4 and n.num_addresses <= MAX_ADDR for a in n]
    web_ip = set()
    names = collections.defaultdict(set)   # (index, name) -> {(address, source)}
    if "shodan" in use and addrs:
        log("Shodan InternetDB:", len(addrs), "addresses")
        t0, errs = time.time(), collections.Counter()

        def look(x):
            i, a = x
            for wait in (15, 45, 0):
                if time.time() - t0 > 900 or sum(errs.values()) > 60:
                    return i, a, None      # refusing or too slow: stop asking
                time.sleep(0.25)           # with 2 workers: below 8 requests a second
                url = f"https://internetdb.shodan.io/{a}"
                try:
                    with urllib.request.urlopen(urllib.request.Request(url, headers={"User-Agent": B.UA}), timeout=15) as r:
                        body = r.read(1 << 20)
                    B._count(url, len(body))
                    return i, a, json.loads(body)
                except urllib.error.HTTPError as e:
                    B._count(url, 0)
                    if e.code == 404:      # nothing known about this address
                        return i, a, {}
                    errs[e.code] += 1
                except Exception as e:
                    B._count(url, 0)
                    errs[type(e).__name__] += 1
                time.sleep(wait)
            return i, a, None
        res = B.pmap(look, addrs, workers=2)
        bad = sum(j is None for _, _, j in res)
        log(f"  {len(res) - bad} answered, {bad} not, errors {dict(errs)}, {time.time() - t0:.0f} s")
        for i, a, j in res:
            if not j:
                continue
            if WEB_PORTS & set(j.get("ports") or []):
                web_ip.add(a)
            for h in j.get("hostnames") or []:
                h = h.lower().strip(".")
                if HOST.match(h) and not generic(h, a):
                    names[(i, h)].add((a, "shodan"))
        status["shodan"] = {"ok": bad < len(res) / 2, "addresses": len(res), "failed": bad, "with_web": len(web_ip)}
    if "ptr" in use and addrs:
        rev = {".".join(reversed(a.split("."))) + ".in-addr.arpa": (i, a) for i, a in addrs}
        ans, st = resolve_all(((q, "PTR") for q in rev), server, concurrency=100)
        for (q, _), vals in ans.items():
            i, a = rev[q]
            for h in vals:
                if HOST.match(h) and not generic(h, a):
                    names[(i, h)].add((a, "ptr"))
        status["ptr"] = {"ok": st["answered"] > 0, "addresses": len(rev), "with_name": len(ans), "timeouts": st["timeout"]}
    # a name only counts if it points back into the prefix today
    if names:
        ans, _ = resolve_all(((h, "A") for h in {h for _, h in names}), server, concurrency=50)
        kept = 0
        for (i, h), seen in names.items():
            inside = [v for v in ans.get((h, "A"), []) if ip.ip_address(v) in nets[i]]
            if inside:
                kept += 1
                e = found[i][h]
                e["ips"].update(inside)
                e["src"].update(s for _, s in seen)
        status["names"] = {"seen": len(names), "confirmed": kept}

    for c, f in zip(inv, found):
        merged = {}
        for h, e in sorted(f.items(), key=lambda x: (x[0].removeprefix("www."), len(x[0]))):
            k = h.removeprefix("www.")
            m = merged.setdefault(k, {"host": h, "ips": set(), "src": set(), "orgs": []})
            m["ips"] |= e["ips"]
            m["src"] |= e["src"]
            m["orgs"] = m["orgs"] or e["orgs"]
        sites, hosts = [], []
        for k, m in merged.items():
            m["orgs"] = m["orgs"] or owner(m["host"])
            named = [n for _, n in m["orgs"] if n]
            row = {"host": m["host"], "ips": sorted(m["ips"], key=lambda a: int(ip.ip_address(a))), "src": sorted(m["src"]),
                   "org": named[0] if named else None, "orgnr": next((nr for nr, n in m["orgs"] if n), None), "org_more": max(0, len(named) - 1)}
            web = "brreg" in m["src"] or m["ips"] & web_ip
            (sites if web else hosts).append(row)
        c["sites"] = sorted(sites, key=lambda r: (r["org"] is None, r["host"].removeprefix("www.")))
        c["hosts"] = hosts
        c["enumerated"] = c["net"].version == 4 and c["net"].num_addresses <= MAX_ADDR
    return status


# ---------------------------------------------------------------- main
def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--country", default="NO", choices=sorted(COUNTRIES))
    ap.add_argument("--out", required=True)
    ap.add_argument("--resolver", default=None, help="DNS server (default: the system's own)")
    ap.add_argument("--sources", default="brreg,ptr,shodan", help="website sources to use, comma separated")
    ap.add_argument("--no-websites", action="store_true")
    a = ap.parse_args()
    cc = a.country
    d = os.path.join(ROOT, data_dir(cc))
    rows = {r["asn"]: r for r in json.load(open(os.path.join(d, f"{cc.lower()}_asns_rpki.json")))}
    state = json.load(open(os.path.join(d, "state.json")))["asns"]
    names = {}
    for r in csv.DictReader(io.StringIO(B.get(B.IPVERSE_ASINFO, as_json=False))):
        names[int(r["asn"])] = r.get("description") or r.get("handle") or ""

    log("rpki.json")
    rpki = B.get(f"{B.CONSOLE}/rpki.json", timeout=900)
    idx = B.build_index(rpki["roas"])
    log("RIS dumps")
    table, ris_time = load_table()
    space = country_space(cc)
    log(len(table), "routes;", len(space[4]), "IPv4 and", len(space[6]), "IPv6 ranges delegated to", cc)
    base = {v: statistics.median(n for p, _, n in table if n >= ROUTE_PEERS and (":" in p) == (v == 6)) for v in (4, 6)}
    inv = find_invalid(table, idx, set(rows), space)
    log(len(inv), "invalid routes; peers:", collections.Counter("10+" if c["peers"] >= 10 else "3-9" for c in inv))
    remaining(inv, table, idx)
    del table
    for c in inv:
        add_holder(c)
        fb = c["fallback"]
        if c["impact"] == "other":
            nb = (state.get(str(c["origin"])) or {}).get("nb")
            if nb is None:
                try:
                    j = B.get(f"{B.RIPESTAT}/asn-neighbours/data.json?resource=AS{c['origin']}&sourceapp={B.SOURCEAPP}", tries=3, timeout=90)
                    nb = [[x["asn"], x["power"]] for x in j["data"].get("neighbours", [])]
                except Exception:
                    nb = []
            c["fallback_is_neighbour"] = fb["origin"] in {b for b, _ in nb}
        log(c["impact"], c["prefix"], f"AS{c['origin']}", f"peers {c['peers']}", c["why"], c["roas"][:3], "| left:", fb, "| holder:", c["holder"], "| alloc:", c["allocation"])
    status = {} if a.no_websites else websites(inv, a.resolver or system_resolver(), set(a.sources.split(",")))

    order = {"dark": 0, "other": 1, "same": 2}
    inv.sort(key=lambda c: (order[c["impact"]], -len(c.get("sites", [])), c["net"].version, int(c["net"].network_address)))
    nm = lambda n: (rows.get(n) or {}).get("name") or names.get(n) or ""
    out = []
    for c in inv:
        out.append({"prefix": c["prefix"], "version": c["net"].version, "addresses": c["net"].num_addresses if c["net"].version == 4 else None,
                    "origin": c["origin"], "origin_name": nm(c["origin"]), "asn_in_country": c["asn_in_country"], "space_in_country": c["space_in_country"],
                    "peers": c["peers"], "peers_typical": int(base[c["net"].version]), "impact": c["impact"], "why": c["why"],
                    "roas": [{"asn": r[0], "prefix": r[1], "maxlen": r[2], "name": nm(r[0])} for r in c["roas"]],
                    "fallback": c["fallback"] and {**c["fallback"], "name": nm(c["fallback"]["origin"])},
                    "fallback_is_neighbour": c.get("fallback_is_neighbour", False), "more_cover": c["more_cover"],
                    "holder": c["holder"], "allocation": c["allocation"],
                    "sites": c.get("sites", []), "hosts": c.get("hosts", []), "enumerated": c.get("enumerated", False)})
        x = out[-1]
        log(x["impact"].upper(), x["prefix"], f"AS{x['origin']} {x['origin_name']}", f"peers {x['peers']}/{x['peers_typical']}", x["why"],
            "| fallback", x["fallback"] and f"{x['fallback']['prefix']} AS{x['fallback']['origin']} {x['fallback']['state']}", "nb" if x["fallback_is_neighbour"] else "",
            "| holder", x["holder"] and x["holder"]["name"], "| alloc", x["allocation"] and x["allocation"]["name"], "| sites", len(x["sites"]), "hosts", len(x["hosts"]))
    os.makedirs(os.path.join(a.out, "data"), exist_ok=True)
    meta = {"country": {"code": cc, **COUNTRIES[cc]}, "generated": B.dt.datetime.now(B.dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "rpki_buildtime": rpki.get("metadata", {}).get("buildtime"), "ris_time": ris_time, "route_peers": ROUTE_PEERS,
            "invalid_peers": INVALID_PEERS, "websites": status,
            "traffic": {"requests": sum(t["requests"] for t in B.TRAFFIC.values()), "bytes": sum(t["bytes"] for t in B.TRAFFIC.values()), "hosts": B.TRAFFIC}}
    json.dump({"meta": meta, "prefixes": out}, open(os.path.join(a.out, "data", f"{cc.lower()}_rov_impact.json"), "w"), ensure_ascii=False, indent=1)
    log("website sources:", json.dumps(status))
    log("traffic:", json.dumps(B.TRAFFIC))


if __name__ == "__main__":
    main()
