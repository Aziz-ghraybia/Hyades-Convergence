"""Online reputation providers for Tier 2 (alert-level lookups).

Each provider turns one public indicator into a short, normalised summary:
  {"verdict": malicious|suspicious|benign|unknown, "score": ..., "details": {...}}
'unknown' means 'no evidence either way', never 'clean'. Only GreyNoise can say benign
(a known business service or a benign mass scanner).

Free-tier limits (checked 2026-12) are enforced from the audit log, so they hold across runs:
  Shodan InternetDB  no key, free for non-commercial use, weekly data      -> self-limit 2000/day
  AbuseIPDB          free key, 1,000 checks/day
  CrowdSec CTI       free console-account key, 120 lookups/month          -> cache 7 days
  AlienVault OTX     free key (personal email); self-limit 1000/day
  VirusTotal         free key, 500 requests/day and 4/minute, non-commercial use only
  GreyNoise Community no key: the free key needs a work email, but the endpoint answers
                     unauthenticated callers with a small daily limit. Best effort; 50/week assumed.
"""
import json, os, urllib.parse

DAY, WEEK = 86400, 7 * 86400

class Provider:
    name = ""; kinds = ("ip",); key_env = None; key_required = True
    limit, period = 1000, DAY            # quota: at most `limit` requests per `period` seconds
    min_interval = 1.0                   # seconds between two requests
    ttl = DAY                            # how long a cached answer counts as fresh

    @property
    def key(self):
        return os.environ.get(self.key_env, "") if self.key_env else ""

    def enabled(self):
        return bool(self.key) or not self.key_required

    def request(self, indicator, kind):   # -> (url, headers)
        raise NotImplementedError

    def parse(self, status, body, kind):  # -> summary dict, or raise on errors that should not be cached
        raise NotImplementedError

def _json(body):
    return json.loads(body.decode("utf-8", "replace") or "{}")

def _http_error(status, body):
    raise RuntimeError(f"HTTP {status}: {body[:200].decode('utf-8', 'replace')}")

class ShodanInternetDB(Provider):
    name = "shodan_internetdb"; key_required = False
    limit, period, min_interval, ttl = 2000, DAY, 1.0, WEEK
    BAD_TAGS = {"malware", "c2", "compromised", "botnet"}
    def request(self, ip, kind):
        return f"https://internetdb.shodan.io/{ip}", {}
    def parse(self, status, body, kind):
        if status == 404:
            return {"verdict": "unknown", "details": {"seen": False}}
        if status != 200:
            _http_error(status, body)
        d = _json(body); tags = d.get("tags", [])
        return {"verdict": "suspicious" if self.BAD_TAGS & set(tags) else "unknown",
                "details": {"seen": True, "ports": d.get("ports", [])[:30], "tags": tags,
                            "vulns": d.get("vulns", [])[:20], "hostnames": d.get("hostnames", [])[:5]}}

class AbuseIPDB(Provider):
    name = "abuseipdb"; key_env = "ABUSEIPDB_API_KEY"
    limit, period, min_interval, ttl = 1000, DAY, 0.3, DAY
    def request(self, ip, kind):
        q = urllib.parse.urlencode({"ipAddress": ip, "maxAgeInDays": 90})
        return f"https://api.abuseipdb.com/api/v2/check?{q}", {"Key": self.key, "Accept": "application/json"}
    def parse(self, status, body, kind):
        if status != 200:
            _http_error(status, body)
        d = _json(body).get("data", {}); score = d.get("abuseConfidenceScore", 0)
        verdict = "malicious" if score >= 75 else "suspicious" if score >= 25 else "unknown"
        return {"verdict": verdict, "score": score,
                "details": {k: d.get(k) for k in ("totalReports", "numDistinctUsers", "lastReportedAt",
                                                   "countryCode", "isp", "usageType", "isTor")}}

class GreyNoise(Provider):
    # Works without a key (best effort, small unauthenticated limit). A key is used if you have one.
    name = "greynoise"; key_env = "GREYNOISE_API_KEY"; key_required = False
    limit, period, min_interval, ttl = 50, WEEK, 1.0, WEEK
    def request(self, ip, kind):
        return f"https://api.greynoise.io/v3/community/{ip}", ({"key": self.key} if self.key else {})
    def parse(self, status, body, kind):
        if status == 404:
            return {"verdict": "unknown", "details": {"observed": False}}
        if status != 200:
            _http_error(status, body)
        d = _json(body); c = d.get("classification")
        verdict = "malicious" if c == "malicious" else "benign" if c == "benign" or d.get("riot") else "unknown"
        return {"verdict": verdict, "details": {k: d.get(k) for k in ("classification", "noise", "riot", "name", "last_seen")}}

class VirusTotal(Provider):
    name = "virustotal"; kinds = ("ip", "domain"); key_env = "VT_API_KEY"
    limit, period, min_interval, ttl = 500, DAY, 15.5, DAY     # 4/minute -> one every 15 s
    def request(self, ind, kind):
        path = "ip_addresses" if kind == "ip" else "domains"
        return f"https://www.virustotal.com/api/v3/{path}/{ind}", {"x-apikey": self.key}
    def parse(self, status, body, kind):
        if status == 404:
            return {"verdict": "unknown", "details": {"known": False}}
        if status != 200:
            _http_error(status, body)
        a = _json(body).get("data", {}).get("attributes", {}); st = a.get("last_analysis_stats", {})
        bad = st.get("malicious", 0)
        verdict = "malicious" if bad >= 3 else "suspicious" if bad >= 1 or st.get("suspicious", 0) >= 2 else "unknown"
        return {"verdict": verdict, "score": bad,
                "details": {"stats": st, "reputation": a.get("reputation"), "as_owner": a.get("as_owner"),
                            "country": a.get("country")}}

class CrowdSec(Provider):
    """Fills GreyNoise's role (what was this IP doing?) with a free console account.
    Community key: 120 lookups/month (docs, 2026-12). Also returns ATT&CK techniques seen per IP."""
    name = "crowdsec"; key_env = "CROWDSEC_API_KEY"
    limit, period, min_interval, ttl = 120, 30 * DAY, 1.0, WEEK
    SAFE = {"safe", "known", "benign"}
    def request(self, ip, kind):
        return f"https://cti.api.crowdsec.net/v2/smoke/{ip}", {"x-api-key": self.key}
    def parse(self, status, body, kind):
        if status == 404:
            return {"verdict": "unknown", "details": {"seen": False}}
        if status != 200:
            _http_error(status, body)
        d = _json(body)
        rep = (d.get("reputation") or "").lower()
        fps = (d.get("classifications") or {}).get("false_positives") or []
        verdict = ("malicious" if rep == "malicious" else "suspicious" if rep == "suspicious"
                   else "benign" if rep in self.SAFE or fps else "unknown")
        total = ((d.get("scores") or {}).get("overall") or {}).get("total")
        return {"verdict": verdict, "score": total,
                "details": {"reputation": rep or None,
                            "behaviors": [b.get("name") for b in d.get("behaviors") or []][:10],
                            "mitre_techniques": [t.get("name") for t in d.get("mitre_techniques") or []][:10],
                            "false_positives": [f.get("name") for f in fps][:5],
                            "background_noise_score": d.get("background_noise_score"),
                            "first_seen": (d.get("history") or {}).get("first_seen"),
                            "last_seen": (d.get("history") or {}).get("last_seen")}}

class OTX(Provider):
    """AlienVault OTX (LevelBlue): free account with any email. Pulses are community reports and
    noisy, so pulses alone only ever make an indicator 'suspicious', never 'malicious'."""
    name = "otx"; kinds = ("ip", "domain"); key_env = "OTX_API_KEY"
    limit, period, min_interval, ttl = 1000, DAY, 1.0, DAY     # self-limit; OTX is generous
    def request(self, ind, kind):
        path = "IPv4" if kind == "ip" and ":" not in ind else "IPv6" if kind == "ip" else "domain"
        return f"https://otx.alienvault.com/api/v1/indicators/{path}/{ind}/general", {"X-OTX-API-KEY": self.key}
    def parse(self, status, body, kind):
        if status == 404:
            return {"verdict": "unknown", "details": {"pulses": 0}}
        if status != 200:
            _http_error(status, body)
        d = _json(body); pi = d.get("pulse_info") or {}; n = pi.get("count", 0)
        allow = [v.get("name") or v.get("source") for v in d.get("validation") or []]
        verdict = "benign" if allow else "suspicious" if n >= 3 else "unknown"
        return {"verdict": verdict, "score": n,
                "details": {"pulses": n, "allowlisted_by": allow[:5],
                            "pulse_names": [p.get("name") for p in pi.get("pulses") or []][:5]}}

ALL = [ShodanInternetDB(), AbuseIPDB(), CrowdSec(), OTX(), VirusTotal(), GreyNoise()]

def selected():
    """INTEL_PROVIDERS (comma list) limits which providers may be used; default: all that are enabled."""
    want = {x.strip() for x in os.environ.get("INTEL_PROVIDERS", "").split(",") if x.strip()}
    return [p for p in ALL if not want or p.name in want]
