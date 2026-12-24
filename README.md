# RPKI: ROA & ASPA posture in the Nordic and Baltic countries, Ireland, the Netherlands and the Czech Republic

Public dashboards showing RPKI deployment for every ASN in Norway, Sweden, Finland,
Denmark, Iceland, Estonia, Latvia, Lithuania, Ireland, the Netherlands and the Czech Republic: route-origin validity of every announcement, ROA quality (maxLength exposure,
leftover ROAs) and ASPA records compared with observed upstreams.

| Country | Dashboard | Data |
|---|---|---|
| Norway | https://rpki.thorsheim.net/ | `docs/data/` |
| Sweden | https://rpki.thorsheim.net/se/ | `docs/se/data/` |
| Finland | https://rpki.thorsheim.net/fi/ | `docs/fi/data/` |
| Denmark | https://rpki.thorsheim.net/dk/ | `docs/dk/data/` |
| Iceland | https://rpki.thorsheim.net/is/ | `docs/is/data/` |
| Estonia | https://rpki.thorsheim.net/ee/ | `docs/ee/data/` |
| Latvia | https://rpki.thorsheim.net/lv/ | `docs/lv/data/` |
| Lithuania | https://rpki.thorsheim.net/lt/ | `docs/lt/data/` |
| Ireland | https://rpki.thorsheim.net/ie/ | `docs/ie/data/` |
| Netherlands | https://rpki.thorsheim.net/nl/ | `docs/nl/data/` |
| Czech Republic | https://rpki.thorsheim.net/cz/ | `docs/cz/data/` |

**Country overview:** https://rpki.thorsheim.net/overview/ (formerly /nordic/, which redirects) ranks the countries side by side
(sortable by each measure) and lists every routed network with full ROA coverage (all
announcements RPKI-valid) and an ASPA. It reads the country data files in the browser, so it
is always in step with the country dashboards.

Rebuilt daily by a GitHub Action (`.github/workflows/update.yml`). Each country is built
separately, so one country failing does not hold back the others; a later run the same day
retries only the countries that did not update.

## Data sources

- **ROAs and ASPAs:** the full validated output (`rpki.json`) of the
  [rpki-client console](https://console.rpki-client.org/), all five RIR trust anchors
  (downloaded once per run and shared by all countries).
- **The country's ASNs:** RIPEstat `country-resource-list` for the country code, plus ASNs
  with that registry country in [ipverse/asn-info](https://github.com/ipverse/asn-info).
- **Announcements:** the RIPE RIS whois dumps (`riswhoisdump.IPv4.gz` / `.IPv6.gz`), routes
  seen by at least 10 RIS peers; downloaded once per run. RIPEstat `announced-prefixes`
  (at least 10 peers in the last 24 hours) is the fallback if the dumps cannot be fetched.
  `scripts/compare_ris.py` (workflow "Compare RIS dumps") checks that both give the same result.
- **Upstream-side neighbours:** RIPEstat `asn-neighbours`.
- **Organisations:** the RIPE Database split files `ripe.db.aut-num` and `ripe.db.organisation`
  (which organisation holds each ASN, and its name), downloaded once per run. Organisation
  objects with the same name count as one organisation. `scripts/check_orgs.py` (workflow
  "Data source checks", check `orgs`) shows the counts.

Every announcement is validated per RFC 6811 against every VRP worldwide.

## Files

- `scripts/build_data.py --country XX` collects the data for one country and writes
  `<out>/<cc>_*.json` (e.g. `docs/se/data/se_asns_rpki.json`).
- `site/template.html` is the dashboard page; `scripts/make_pages.py` writes one copy per
  country (`docs/index.html` for Norway, `docs/<cc>/index.html` for the others) with the
  country's name, time zone, flag and the country switcher. Edit the template, not the copies.
- `site/overview.html` is the country overview; `make_pages.py` writes it to `docs/overview/index.html`
  (plus a redirect at `docs/nordic/index.html`).
- `scripts/countries.py` is the one list of countries (code, name, adjective, time zone) that
  every script reads; to add a country, add it there and its flag in `make_pages.py`.
- `scripts/daily_gate.py` decides which countries a run should build.
- In each data folder: `history.json` keeps one row of headline figures per day,
  `changes_log.json` every run's changes for the last 30 days, `state.json` the per-ASN
  snapshot the next run compares against, and `<cc>_changes.json` what changed since the
  previous run.

## ROV impact preview

https://rpki.thorsheim.net/preview/rov-impact/ (Norway only, not linked from the site) lists
RPKI-invalid routes by what happens in networks that enforce ROV: addresses that go dark, that
may reach another network, or that fall back to a valid route, with the address holder and known
websites. Refresh it by starting the workflow "ROV impact preview (manual)".

It is separate from everything else: the daily update and the other pages do not use it.
**To remove it**, delete these and push:

    git rm -r scripts/rov_impact.py scripts/rov_impact_page.py site/rov-impact.html \
              .github/workflows/rov-impact.yml docs/preview

The tag `before-rov-impact` marks the last version without it.

## Security

- The pages only render outside data as text (network names come from public registries and are
  chosen by whoever registers an AS), and each page carries a Content-Security-Policy that allows
  only the site's own files and the page's own inline scripts (by hash, added by `make_pages.py`).
- d3 is served from the site itself (`docs/vendor/`, from the npm package d3@7.9.0), not a CDN.
- The workflow pins every action to an exact commit (Dependabot proposes updates monthly). The
  build job can only push to this repository; only the deploy job can publish the site.
- Downloads are capped (200 MB as transferred, 1 GB decompressed), so a broken or hostile source
  can at worst fail a run; the previous data then stays online.

Run locally with `python scripts/build_data.py --country SE --out docs/se/data`
(Python 3.10+, no dependencies), then serve `docs/` with any static web server.
