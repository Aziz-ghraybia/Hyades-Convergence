"""Shared helpers for the intel jobs: HTTP with the standard library, privacy guard."""
import datetime as dt, ipaddress, os, re, urllib.error, urllib.request

USER_AGENT = "hyades-convergence-intel/1.0 (academic SOC project)"

def now():
    return dt.datetime.now(dt.timezone.utc)

def iso(t=None):
    return (t or now()).isoformat(timespec="seconds").replace("+00:00", "Z")

def http_get(url, headers=None, timeout=60):
    """GET -> (status, body bytes). HTTP errors return their status instead of raising,
    so callers can treat 404 'not found' as an answer. Network errors raise OSError."""
    req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT, **(headers or {})})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return r.status, r.read()
    except urllib.error.HTTPError as e:
        return e.code, e.read() or b""

# ---------------------------------------------------------------- privacy guard
# Only public indicators may leave the network. Internal IPs, hostnames, user names and
# internal domains never do. INTERNAL_DOMAINS adds the organisation's own domains.
INTERNAL_SUFFIXES = tuple(s.strip().lower().lstrip(".") for s in
                          os.environ.get("INTERNAL_DOMAINS", "froth.ly,local,localdomain,internal,lan,corp,home.arpa").split(",")
                          if s.strip())
DOMAIN_RE = re.compile(r"^(?=.{4,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$")

def kind_of(indicator):
    """'ip', 'domain' or None (anything else is never sent)."""
    try:
        ipaddress.ip_address(indicator); return "ip"
    except ValueError:
        pass
    return "domain" if DOMAIN_RE.match((indicator or "").lower()) else None

def shareable(indicator):
    """True only for a globally routable IP or a public-looking domain outside INTERNAL_DOMAINS."""
    k = kind_of(indicator)
    if k == "ip":
        return ipaddress.ip_address(indicator).is_global
    if k == "domain":
        d = indicator.lower()
        return not any(d == s or d.endswith("." + s) for s in INTERNAL_SUFFIXES)
    return False
