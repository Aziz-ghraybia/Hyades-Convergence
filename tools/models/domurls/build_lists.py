#!/usr/bin/env python3
"""Rebuild the two lists the DomURLs job uses (detection/domurls/). Not needed to run the job: the lists
are in the repo. This script documents where they come from and makes them reproducible.

  train_domains.csv      labelled registrable domains for the head (label 1 = malicious)
                           benign:    3,000 sampled from the Chrome UX Report top 50k sites, plus
                                      1,500 advertising / analytics domains (Disconnect list), so that
                                      ad networks' odd names are learnt as normal
                           malicious: 4,500 sampled from Phishing.Database (active phishing domains),
                                      minus any domain that is on the CrUX list or the Disconnect list
                                      (phishing hosted on big platforms would teach 'pages.dev is bad')
  known_domains.txt.gz   never alerted on: the CrUX top 100k sites + Disconnect domains

Disconnect's 'Cryptomining' category is left out of both, so mining services are never taught as normal.
Sources (all on GitHub):
  https://github.com/zakird/crux-top-lists            data/global/current.csv.gz   (origin, rank bucket)
  https://github.com/disconnectme/disconnect-tracking-protection   services.json
  https://github.com/mitchellkrogza/Phishing.Database  phishing-domains-ACTIVE.txt
Needs: pip install tldextract. Run from the repo root: python3 tools/models/domurls/build_lists.py
"""
import csv, gzip, io, json, random, sys, urllib.request
import tldextract

CRUX = "https://raw.githubusercontent.com/zakird/crux-top-lists/main/data/global/current.csv.gz"
DISCONNECT = "https://raw.githubusercontent.com/disconnectme/disconnect-tracking-protection/master/services.json"
PHISH = "https://raw.githubusercontent.com/mitchellkrogza/Phishing.Database/master/phishing-domains-ACTIVE.txt"
OUT = "detection/domurls/"
N_TOP, N_TRACK, N_MAL, SEED = 3000, 1500, 4500, 42

ex = tldextract.TLDExtract(suffix_list_urls=(), cache_dir=None)
def reg(h):
    return ex(h.strip().lower()).top_domain_under_public_suffix

def get(url):
    print(f"downloading {url}", file=sys.stderr)
    with urllib.request.urlopen(url, timeout=120) as r:
        return r.read()

def disconnect_domains(raw):
    track, crypto = set(), set()
    for cat, entries in json.loads(raw)["categories"].items():
        for ent in entries:
            for _, sites in ent.items():
                for _, lst in sites.items():
                    if isinstance(lst, list):
                        (crypto if cat == "Cryptomining" else track).update(d for d in map(reg, lst) if d)
    return track - crypto, crypto

def main():
    track, crypto = disconnect_domains(get(DISCONNECT))
    crux_all, top50, top100 = set(), set(), set()
    for r in csv.DictReader(io.TextIOWrapper(gzip.GzipFile(fileobj=io.BytesIO(get(CRUX))))):
        d = reg(r["origin"].split("://", 1)[-1].split("/")[0].split(":")[0])
        if not d:
            continue
        crux_all.add(d)
        rank = int(r["rank"])
        if rank <= 50000:
            top50.add(d)
        if rank <= 100000:
            top100.add(d)
    phish = {reg(l) for l in get(PHISH).decode(errors="replace").splitlines() if l.strip() and not l.startswith("#")}
    mal = sorted(phish - crux_all - track - {""})
    rnd = random.Random(SEED)
    benign = list(dict.fromkeys(rnd.sample(sorted(top50 - crypto), N_TOP) + rnd.sample(sorted(track), N_TRACK)))
    malicious = rnd.sample(mal, N_MAL)
    rows = [(d, 0) for d in benign] + [(d, 1) for d in malicious]
    rnd.shuffle(rows)
    with open(OUT + "train_domains.csv", "w", newline="") as f:
        w = csv.writer(f); w.writerow(["domain", "label"]); w.writerows(rows)
    known = sorted((top100 | track) - crypto)
    with gzip.open(OUT + "known_domains.txt.gz", "wt") as f:
        f.write("\n".join(known) + "\n")
    print(f"train_domains.csv: {len(benign)} benign, {len(malicious)} malicious; "
          f"known_domains.txt.gz: {len(known)} domains", file=sys.stderr)

if __name__ == "__main__":
    main()
