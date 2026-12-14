"""Tier 1 of the hybrid intel design: download public bulk datasets into local files.

The enrichment worker never goes online. It reads what this job leaves in
enrichment/data/feeds/. Run it on demand or on a schedule (e.g. daily):

  docker compose run --rm intel python sync_feeds.py              # all sources
  docker compose run --rm intel python sync_feeds.py --only kev   # one source
  docker compose run --rm intel python sync_feeds.py --check      # is every source reachable?
  then: docker compose restart enrichment   (and backfill.py to re-enrich old events)

Each source is fetched and normalised on its own into feeds/src/<name>.json with its URL
and fetch time. If a source fails, its previous snapshot is kept and the failure is
recorded in feeds/manifest.json, so one dead feed never empties the others.
The final files the worker reads are then rebuilt from whatever snapshots exist:

  feeds/cve_catalog.json      per CVE on our assets: description, CWE, CVSS, KEV, EPSS, ATT&CK
  feeds/attack_techniques.json ATT&CK technique id -> name, tactics (names for every technique we show)
  feeds/ioc_feeds.csv          IPs and domains from public blocklists (same columns as ioc.csv)
  feeds/ioc_networks.csv       CIDR ranges from public blocklists

Where each link comes from (and why):
  CVE -> description, CWE, CVSS   CVE Program record (cvelistV5), CWE/CVSS from the CISA ADP container
  CVE -> known exploited          CISA KEV catalog
  CVE -> exploit probability      FIRST EPSS
  CVE -> ATT&CK                   Center for Threat-Informed Defense KEV mappings (expert-made).
                                  NOT derived through CWE -> CAPEC: that chain gives no technique for
                                  most CVEs and unrelated ones for broad CWEs such as CWE-20.
  CWE -> CAPEC                    MITRE CAPEC catalog, kept as context only
"""
import argparse, csv, io, json, os, re, sys, time
from common import http_get, iso, now

DATA = os.environ.get("ENRICH_DATA", os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "enrichment", "data"))
GH = "https://raw.githubusercontent.com"
ABUSECH_KEY = os.environ.get("ABUSECH_AUTH_KEY", "")
MAX_CAPEC = 8          # a CWE linked to more CAPEC patterns than this is too broad to be informative

URLS = {
    "attack": f"{GH}/mitre/cti/master/enterprise-attack/enterprise-attack.json",
    "capec": f"{GH}/mitre/cti/master/capec/2.1/stix-capec.json",
    "kev": [f"{GH}/cisagov/kev-data/main/known_exploited_vulnerabilities.json",
            "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"],
    "ctid_kev": f"{GH}/center-for-threat-informed-defense/mappings-explorer/main/mappings/kev/"
                "attack-16.1/kev-07.28.2025/enterprise/kev-07.28.2025_attack-16.1-enterprise.json",
    "cve": f"{GH}/CVEProject/cvelistV5/main/cves/{{year}}/{{bucket}}/{{cve}}.json",
    "epss": "https://api.first.org/data/v1/epss?cve={cves}",
    "feodo": "https://feodotracker.abuse.ch/downloads/ipblocklist.csv",
    # abuse.ch retired the keyless .../downloads/text_online/ (HTTP 410, late 2026). The v2 export needs
    # the free Auth-Key IN THE URL PATH, so it is filled in at request time and masked in every log/file.
    "urlhaus": "https://urlhaus-api.abuse.ch/v2/files/exports/{key}/recent.csv",
    "drop": "https://www.spamhaus.org/drop/drop_v4.json",
}

# ---------------------------------------------------------------- fetch
def redact(text):
    """Never write the abuse.ch key (it sits in the URLhaus URL) to a log, a snapshot or the manifest."""
    return str(text).replace(ABUSECH_KEY, "<ABUSECH_AUTH_KEY>") if ABUSECH_KEY else str(text)

def feed_url(name):
    if name != "urlhaus":
        return URLS[name]
    if not ABUSECH_KEY:
        raise RuntimeError("needs ABUSECH_AUTH_KEY in .env (free abuse.ch account); "
                           "the keyless URLhaus download was retired (HTTP 410)")
    return URLS["urlhaus"].format(key=ABUSECH_KEY)

def fetch(url, timeout=180):
    urls = url if isinstance(url, list) else [url]
    errors = []
    for u in urls:
        try:
            hdr = {"Auth-Key": ABUSECH_KEY} if ABUSECH_KEY and "abuse.ch" in u else {}
            status, body = http_get(u, hdr, timeout)
            if status == 200:
                return u, body
            errors.append(redact(f"{u}: HTTP {status}"))
        except OSError as e:
            errors.append(redact(f"{u}: {e}"))
    raise RuntimeError("; ".join(errors))

# ---------------------------------------------------------------- parsers (pure, unit-tested)
def parse_attack(raw):
    """enterprise-attack STIX -> {T1059.004: {name, tactics}} (revoked/deprecated dropped)."""
    out = {}
    for o in json.loads(raw)["objects"]:
        if o.get("type") != "attack-pattern" or o.get("revoked") or o.get("x_mitre_deprecated"):
            continue
        tid = next((r["external_id"] for r in o.get("external_references", []) if r.get("source_name") == "mitre-attack"), None)
        if tid:
            out[tid] = {"name": o["name"], "tactics": sorted({p["phase_name"] for p in o.get("kill_chain_phases", [])
                                                              if p.get("kill_chain_name") == "mitre-attack"})}
    return out

def parse_capec(raw):
    """CAPEC STIX -> {CWE-78: [{id: CAPEC-88, name}]} (deprecated/obsolete patterns dropped)."""
    out = {}
    for o in json.loads(raw)["objects"]:
        if o.get("type") != "attack-pattern" or o.get("x_capec_status") in ("Deprecated", "Obsolete"):
            continue
        refs = o.get("external_references", [])
        cid = next((r["external_id"] for r in refs if r.get("source_name") == "capec"), None)
        for r in refs:
            if r.get("source_name") == "cwe" and cid:
                out.setdefault(r["external_id"], []).append({"id": cid, "name": o["name"]})
    return out

def parse_kev(raw):
    return {v["cveID"]: {"date_added": v.get("dateAdded"), "ransomware": v.get("knownRansomwareCampaignUse"),
                         "name": v.get("vulnerabilityName"), "cwes": v.get("cwes", [])}
            for v in json.loads(raw)["vulnerabilities"]}

def parse_ctid_kev(raw):
    """CTID KEV mapping -> {CVE: [{technique, name, mapping_type}]}."""
    out = {}
    for m in json.loads(raw)["mapping_objects"]:
        if m.get("status", "complete") != "complete" or not m.get("attack_object_id"):
            continue
        out.setdefault(m["capability_id"], []).append(
            {"technique": m["attack_object_id"], "name": m.get("attack_object_name"), "mapping_type": m.get("mapping_type")})
    return out

def parse_cve_record(raw):
    """CVE JSON 5 record -> {description, cwe, cvss}. CWE/CVSS come from the CNA or the CISA ADP container."""
    d = json.loads(raw)
    containers = [d["containers"]["cna"]] + d["containers"].get("adp", [])
    desc = next((x["value"] for x in d["containers"]["cna"].get("descriptions", []) if x.get("lang", "en").startswith("en")), None)
    cwe = []
    for c in containers:
        for pt in c.get("problemTypes", []):
            for x in pt.get("descriptions", []):
                cid = x.get("cweId") or (re.match(r"(CWE-\d+)", x.get("description", "")) or [None])[0]
                if cid and cid not in cwe:
                    cwe.append(cid)
    cvss = None
    for c in containers:
        for m in c.get("metrics", []):
            for k in ("cvssV4_0", "cvssV3_1", "cvssV3_0"):
                if k in m and cvss is None:
                    cvss = {"version": m[k].get("version"), "score": m[k].get("baseScore"),
                            "severity": m[k].get("baseSeverity"), "vector": m[k].get("vectorString")}
    return {"description": desc, "cwe": cwe, "cvss": cvss}

def parse_epss(raw):
    return {r["cve"]: {"score": float(r["epss"]), "percentile": float(r["percentile"]), "date": r.get("date")}
            for r in json.loads(raw).get("data", [])}

def parse_feodo(raw):
    rows = [l for l in raw.decode("utf-8", "replace").splitlines() if l.strip() and not l.startswith("#")]
    out = []
    for r in csv.reader(rows):
        if len(r) >= 6 and r[1].count(".") == 3:
            out.append({"indicator": r[1], "type": "ip", "severity": "high",
                        "description": f"Feodo Tracker botnet C2 ({r[5]}), first seen {r[0]}"})
    return out

def parse_urlhaus(raw):
    """URLhaus export (CSV: id,dateadded,url,url_status,...; or one URL per line) -> unique host names
    of URLs still online. IP hosts are skipped: Feodo covers C2 IPs."""
    seen = {}
    for l in raw.decode("utf-8", "replace").splitlines():
        l = l.strip()
        if not l or l.startswith("#"):
            continue
        cols = next(csv.reader([l])) if "," in l else [l]
        url = next((c for c in cols if "://" in c), None)
        if not url or any(c.strip().lower() == "offline" for c in cols):
            continue
        m = re.match(r"^[a-z]+://([^/:?#]+)", url.strip(), re.I)
        if m and not re.fullmatch(r"[\d.]+", m.group(1)):
            h = m.group(1).lower()
            seen.setdefault(h, {"indicator": h, "type": "domain", "severity": "medium",
                                "description": "URLhaus: hosts a malware URL that is still online"})
    return list(seen.values())

def parse_drop(raw):
    out = []
    for l in raw.decode("utf-8", "replace").splitlines():
        l = l.strip()
        if not l:
            continue
        o = json.loads(l)
        if "cidr" in o:
            out.append({"cidr": o["cidr"], "severity": "high", "description": f"Spamhaus DROP {o.get('sblid', '')}".strip()})
    return out

# ---------------------------------------------------------------- sources
def asset_cves(data_dir):
    cves = set()
    with open(os.path.join(data_dir, "assets.csv"), newline="") as f:
        for r in csv.DictReader(l for l in f if l.strip() and not l.startswith("#")):
            cves.update(c for c in (r.get("cves") or "").split(";") if c)
    return sorted(cves)

def cve_url(cve):
    _, year, num = cve.split("-")
    return URLS["cve"].format(year=year, bucket=f"{num[:-3]}xxx", cve=cve)

def src_cve(data_dir):
    out, used = {}, []
    for cve in asset_cves(data_dir):
        url, body = fetch(cve_url(cve), 60)
        out[cve] = parse_cve_record(body); used.append(url)
    return used, out

def src_epss(data_dir):
    cves = asset_cves(data_dir)
    url, body = fetch(URLS["epss"].format(cves=",".join(cves)), 60)
    return [url], parse_epss(body)

SIMPLE = {"attack": parse_attack, "capec": parse_capec, "kev": parse_kev, "ctid_kev": parse_ctid_kev,
          "feodo": parse_feodo, "urlhaus": parse_urlhaus, "drop": parse_drop}

def run_source(name, data_dir):
    if name == "cve":
        return src_cve(data_dir)
    if name == "epss":
        return src_epss(data_dir)
    url, body = fetch(feed_url(name))
    return [redact(url)], SIMPLE[name](body)

SOURCES = ["attack", "capec", "kev", "ctid_kev", "cve", "epss", "feodo", "urlhaus", "drop"]

# ---------------------------------------------------------------- build the files the worker reads
def load_src(feeds, name):
    p = os.path.join(feeds, "src", f"{name}.json")
    if not os.path.exists(p):
        return {}
    with open(p) as f:
        return json.load(f)

def build(data_dir):
    feeds = os.path.join(data_dir, "feeds")
    s = {n: load_src(feeds, n) for n in SOURCES}
    d = {n: s[n].get("data", {} if n not in ("feodo", "urlhaus", "drop") else []) for n in SOURCES}
    attack = d["attack"]

    catalog = {}
    for cve in asset_cves(data_dir):
        rec, kev = d["cve"].get(cve, {}), d["kev"].get(cve)
        cwe = [c for c in rec.get("cwe", []) if not c.startswith("CWE-noinfo")] or (kev or {}).get("cwes", [])
        e = {"description": rec.get("description"), "cwe": cwe, "cvss": rec.get("cvss"),
             "kev": {"listed": bool(kev), **({"date_added": kev["date_added"], "ransomware": kev["ransomware"]} if kev else {})},
             "epss": d["epss"].get(cve)}
        # CAPEC is context only, and only when the CWE is specific enough to mean something:
        # a broad CWE such as CWE-20 relates to ~50 unrelated patterns (LDAP injection, ...).
        capec, broad = [], []
        for w in cwe:
            pats = d["capec"].get(w, [])
            (broad.append(f"{w} relates to {len(pats)} CAPEC patterns, too broad to list") if len(pats) > MAX_CAPEC
             else capec.extend(pats))
        e["capec"], e["capec_note"] = capec, "; ".join(broad) or None
        maps = d["ctid_kev"].get(cve, [])
        if maps:
            e["attack"] = [{**m, "tactics": attack.get(m["technique"], {}).get("tactics", []),
                            "name": attack.get(m["technique"], {}).get("name", m.get("name"))} for m in maps]
            e["attack_basis"] = "ctid-kev-mapping"
        catalog[cve] = {k: v for k, v in e.items() if v not in (None, [], {})}
    catalog["_meta"] = {"built": iso(), "sources": {n: {"fetched_at": s[n].get("fetched_at"), "url": s[n].get("url")}
                                                    for n in ("cve", "kev", "epss", "ctid_kev", "capec", "attack") if s[n]}}
    write_json(os.path.join(feeds, "cve_catalog.json"), catalog)
    write_json(os.path.join(feeds, "attack_techniques.json"),
               {"_meta": {"source": s["attack"].get("url"), "fetched_at": s["attack"].get("fetched_at")}, **attack})

    with open(os.path.join(feeds, "ioc_feeds.csv"), "w", newline="") as f:
        f.write("# GENERATED by intel/sync_feeds.py -- do not edit; hand-curated indicators go in ../ioc.csv\n")
        w = csv.writer(f); w.writerow(["indicator", "type", "source", "severity", "description"])
        for n in ("feodo", "urlhaus"):
            for r in d[n]:
                w.writerow([r["indicator"], r["type"], f"{n} {s[n].get('fetched_at', '')[:10]}", r["severity"], r["description"]])
    with open(os.path.join(feeds, "ioc_networks.csv"), "w", newline="") as f:
        f.write("# GENERATED by intel/sync_feeds.py -- do not edit\n")
        w = csv.writer(f); w.writerow(["cidr", "source", "severity", "description"])
        for r in d["drop"]:
            w.writerow([r["cidr"], f"drop {s['drop'].get('fetched_at', '')[:10]}", r["severity"], r["description"]])
    return catalog

def write_json(path, obj):
    tmp = path + ".tmp"
    with open(tmp, "w") as f:
        json.dump(obj, f, indent=1, sort_keys=True)
    os.replace(tmp, path)        # atomic: the worker never reads a half-written file

def check_sources(fetch=http_get):
    """Reachability of every feed URL, downloading only the first byte (Range header)."""
    rows = []
    for name in SOURCES:
        t0 = time.time()
        try:
            url = feed_url(name) if name != "cve" else cve_url("CVE-2014-0160")
        except RuntimeError as e:                       # e.g. URLhaus without a key: no request sent
            rows.append((name, "-", 0, f"FAIL: {e}", URLS[name].split("/")[2])); continue
        if name == "epss":
            url = URLS["epss"].format(cves="CVE-2014-0160")
        urls = url if isinstance(url, list) else [url]
        try:
            status, _ = fetch(urls[0], {"Range": "bytes=0-0", **({"Auth-Key": ABUSECH_KEY} if ABUSECH_KEY and "abuse.ch" in urls[0] else {})}, 20)
            ok = status in (200, 206)
            res = "OK" if ok else {401: "FAIL: key rejected or missing (ABUSECH_AUTH_KEY?)", 403: "FAIL: forbidden (key?)",
                                   404: "FAIL: URL moved", 410: "FAIL: endpoint retired (HTTP 410)"}.get(status, f"FAIL: HTTP {status}")
        except OSError as e:
            status, res = "-", "NO CONNECTION: " + redact(e)[:80]      # mask first, then shorten
        rows.append((name, status, int((time.time() - t0) * 1000), res, urls[0].split("/")[2]))
    print(f"{'source':10}{'http':>6}{'ms':>7}  {'host':38}result")
    for n, st, ms, res, host in rows:
        print(f"{n:10}{str(st):>6}{ms:>7}  {host:38}{res}")
    return rows

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--check", action="store_true", help="test that every source is reachable, download nothing")
    ap.add_argument("--only", nargs="*", choices=SOURCES, help="refresh only these sources")
    ap.add_argument("--build-only", action="store_true", help="rebuild output files from existing snapshots, no download")
    ap.add_argument("--data-dir", default=DATA)
    a = ap.parse_args()
    if a.check:
        rows = check_sources()
        sys.exit(1 if any(not r[3].startswith("OK") for r in rows) else 0)
    feeds = os.path.join(a.data_dir, "feeds")
    os.makedirs(os.path.join(feeds, "src"), exist_ok=True)
    mpath = os.path.join(feeds, "manifest.json")
    manifest = json.load(open(mpath)) if os.path.exists(mpath) else {}
    for name in ([] if a.build_only else (a.only or SOURCES)):
        t0 = time.time()
        try:
            urls, data = run_source(name, a.data_dir)
            n = len(data)
            write_json(os.path.join(feeds, "src", f"{name}.json"),
                       {"source": name, "url": urls[0] if len(urls) == 1 else urls, "fetched_at": iso(), "count": n, "data": data})
            manifest[name] = {"status": "ok", "fetched_at": iso(), "count": n, "seconds": round(time.time() - t0, 1)}
            print(f"  {name:9} ok      {n:>7} records")
        except Exception as e:       # one dead feed must not stop the others
            prev = manifest.get(name, {})
            manifest[name] = {**prev, "status": "failed", "last_error": redact(e)[:300], "last_attempt": iso()}
            kept = f"keeping snapshot from {prev['fetched_at']}" if prev.get("fetched_at") else "no snapshot yet"
            print(f"  {name:9} FAILED  ({kept}): {redact(e)[:160]}", file=sys.stderr)
    write_json(mpath, manifest)
    cat = build(a.data_dir)
    print(f"built feeds/: {len([k for k in cat if not k.startswith('_')])} CVE(s) in catalog -> restart enrichment to load")

if __name__ == "__main__":
    main()
