"""UEBA: identity behaviour analytics across sign-ins and cloud activity.

Reads identity events from soc-enriched (Azure AD sign-ins, Office 365, AWS CloudTrail, AnyConnect VPN,
SSH), replays them in time order, and scores each event against what was seen BEFORE it: that identity's
own history and the whole organisation's. Nothing is trained in advance, so it works from the first day;
an identity with no history yet raises no "new ..." signal (no history is not evidence).

Country of an IP: the event's own geolocation (Azure AD sign-ins carry it), else a table built from all
geolocated sign-ins in the data, by exact IP and then by /16 network. The table stands in for a GeoIP
database (IP -> country is static knowledge, not behaviour); it gives the VPN, SSH and cloud events a
country too, so a user's usual country is known before an attacker signs in.

Signals (weight):
  impossible_travel      3  a sign-in from a country new for this user, too far from the user's previous
                            sign-in for the time between them (> 900 km/h). Same-country jumps are
                            IP-geolocation noise; going back to a country the user already used is not
                            travel to flag (otherwise the real user returning after an attacker is flagged)
  failures_then_success  3  2+ failed sign-ins then a success from the same IP within 30 minutes
  key_many_ips           3  one cloud identity used from 3+ networks (/16) within 15 minutes (one console
                            session already spreads over several addresses of one provider)
  new_country            2  a country this user never signed in from (user has history)
  ip_shared_new_user     2  a login from an IP new for this user that exactly one other identity already used
                            (one attacker, several accounts); IPs used by more identities are shared office /
                            provider addresses. Logins only: Office 365 and CloudTrail activity can carry
                            Microsoft's or Amazon's own service addresses as client IP
  error_burst_new_ip     2  10+ failed cloud API calls within 10 minutes from an IP new for the identity
  new_ip                 1  an IP this user never used (user has history)
  new_client_org         1  a client (user agent / device) nobody in the organisation used before
                            (once the organisation has history for that source)

An event scores the sum of its signals. Events of one identity from one IP within 30 minutes form one
alert when the highest event score reaches ALERT_SCORE; level: >= 6 critical, >= 4 high, else medium.
Once a user + IP pair has alerted, later activity from that pair alerts again (continued_activity), so
an attacker's return to an account is not treated as known-good.

  docker compose run --rm detection python ueba.py [--dry-run]
"""
import argparse, collections, datetime as dt, math, os
from alert_schema import make_alert, TEMPLATE

OS_URL = os.environ.get("OPENSEARCH_URL", "http://localhost:9200")
SRC, DST = "soc-enriched", "alerts"
ALERT_SCORE = 3
GAP = dt.timedelta(minutes=30)
DATASETS = ["azure_signin", "o365", "aws_cloudtrail", "cisco_asa", "linux_auth"]
WEIGHTS = {"impossible_travel": 3, "key_many_ips": 3, "new_country": 2, "ip_shared_new_user": 2,
           "failures_then_success": 3, "error_burst_new_ip": 2, "new_ip": 1, "new_client_org": 1,
           "continued_activity": 0}
INFO = {  # signal -> (ATT&CK technique, tactic)
    "impossible_travel": ("T1078.004", "initial-access"), "new_country": ("T1078.004", "initial-access"),
    "ip_shared_new_user": ("T1078", "initial-access"), "new_ip": ("T1078", "initial-access"),
    "new_client_org": ("T1078", "initial-access"), "failures_then_success": ("T1110", "credential-access"),
    "key_many_ips": ("T1078.004", "initial-access"), "error_burst_new_ip": ("T1580", "discovery"),
    "continued_activity": ("T1078", "persistence"),
}
SHARED_IP_USERS = 3          # an IP used by this many identities is a shared office / VPN / cloud egress
LOGIN_ACTIONS = {"sign-in", "UserLoggedIn", "ConsoleLogin", "vpn-session-start", "ssh_accepted"}
MIN_ORG_HISTORY = 20         # events of a source before "nobody used this client" means anything
SPEED_KMH, MIN_KM = 900, 500

def get(d, path):
    for p in path.split("."):
        if not isinstance(d, dict):
            return None
        d = d.get(p)
    return d

def ts(s):
    return dt.datetime.fromisoformat(s.replace("Z", "+00:00"))

def km(a, b):
    """Great-circle distance between two {'lat','lon'} points."""
    la1, lo1, la2, lo2 = map(math.radians, (a["lat"], a["lon"], b["lat"], b["lon"]))
    h = math.sin((la2 - la1) / 2) ** 2 + math.cos(la1) * math.cos(la2) * math.sin((lo2 - lo1) / 2) ** 2
    return 2 * 6371 * math.asin(math.sqrt(h))

def network(ip):
    """/16 for IPv4, /48 for IPv6: addresses of one provider or one user's connection."""
    return ".".join(ip.split(".")[:2]) if "." in ip else ":".join(ip.split(":")[:3])

def is_identity_event(doc):
    """Events that say 'this identity acted from this public IP'."""
    ds = get(doc, "event.dataset")
    if ds not in DATASETS or not get(doc, "user.name") or not get(doc, "source.ip") or get(doc, "source.is_private"):
        return False
    if ds == "aws_cloudtrail":
        return get(doc, "cloudtrail.identity_type") in ("IAMUser", "Root")   # not AWS service roles
    if ds == "cisco_asa":
        return get(doc, "event.action") == "vpn-session-start"
    if ds == "linux_auth":
        return get(doc, "event.action") in ("ssh_accepted", "ssh_failed_password")
    return True

class State:
    """What has been seen so far, per identity and for the organisation."""
    def __init__(self):
        self.user_events = collections.Counter()
        self.user_ips = collections.defaultdict(set)
        self.user_countries = collections.defaultdict(set)
        self.ip_users = collections.defaultdict(set)
        self.geo_ip, self.geo_net = {}, {}             # IP / network -> (country, location): geo_table()
        self.last_geo = {}                             # user -> (time, location, country, ip)
        self.org_clients = collections.defaultdict(set)
        self.org_events = collections.Counter()
        self.fails = collections.defaultdict(collections.deque)      # (user, ip) -> failure times
        self.recent_ips = collections.defaultdict(collections.deque)  # user -> (time, ip)
        self.errors = collections.defaultdict(collections.deque)      # (user, ip) -> error times

def geo_table(events):
    """IP and /16 network -> (country, location), from every event that carries its own geolocation."""
    by_ip, by_net = {}, collections.defaultdict(collections.Counter)
    for _, doc in events:
        ip, c, loc = get(doc, "source.ip"), get(doc, "source.geo.country_iso_code"), get(doc, "source.geo.location")
        if ip and c:
            by_ip[ip] = (c, loc)
            by_net[network(ip)][(c, (loc or {}).get("lat"), (loc or {}).get("lon"))] += 1
    nets = {}
    for net, cnt in by_net.items():
        (c, lat, lon), _ = cnt.most_common(1)[0]
        nets[net] = (c, {"lat": lat, "lon": lon} if lat is not None else None)
    return by_ip, nets

def score(doc, st):
    """-> list of signals for this event, then updates the state with it."""
    user, ip, ds = get(doc, "user.name"), get(doc, "source.ip"), get(doc, "event.dataset")
    t = ts(doc["@timestamp"])
    outcome, cat = get(doc, "event.outcome"), get(doc, "event.category") or []
    geo = get(doc, "source.geo.location")
    known = st.geo_ip.get(ip) or st.geo_net.get(network(ip)) or (None, None)
    country = get(doc, "source.geo.country_iso_code") or known[0]
    loc = geo or known[1]
    client = get(doc, "user_agent.original")
    has_history = st.user_events[user] > 0
    sig = []
    if has_history and ip not in st.user_ips[user]:
        sig.append("new_ip")
        others = st.ip_users[ip] - {user}
        if others and len(others) + 1 < SHARED_IP_USERS and get(doc, "event.action") in LOGIN_ACTIONS:
            sig.append("ip_shared_new_user")
    if has_history and country and st.user_countries[user] and country not in st.user_countries[user]:
        sig.append("new_country")
    if loc and outcome != "failure" and user in st.last_geo:
        t0, loc0, c0, ip0 = st.last_geo[user]
        d = km(loc0, loc); hours = max((t - t0).total_seconds() / 3600, 1 / 3600)
        if (ip != ip0 and country and c0 and country != c0 and country not in st.user_countries[user]
                and d > MIN_KM and d / hours > SPEED_KMH):
            sig.append("impossible_travel")
    if client and st.org_events[ds] >= MIN_ORG_HISTORY and client not in st.org_clients[ds]:
        sig.append("new_client_org")
    if "authentication" in cat and outcome == "success":
        f = st.fails[(user, ip)]
        while f and t - f[0] > dt.timedelta(minutes=30):
            f.popleft()
        if len(f) >= 2:
            sig.append("failures_then_success")
    r = st.recent_ips[user]
    r.append((t, ip))
    while r and t - r[0][0] > dt.timedelta(minutes=15):
        r.popleft()
    if ds == "aws_cloudtrail" and len({network(i) for _, i in r}) >= 3:
        sig.append("key_many_ips")
    if ds == "aws_cloudtrail" and outcome == "failure":
        e = st.errors[(user, ip)]
        e.append(t)
        while e and t - e[0] > dt.timedelta(minutes=10):
            e.popleft()
        new_for_user = ip not in st.user_ips[user] or st.user_events[user] - len(e) < 10
        if len(e) >= 10 and new_for_user:
            sig.append("error_burst_new_ip")
    # --- learn from this event
    if "authentication" in cat and outcome == "failure":
        st.fails[(user, ip)].append(t)
    st.user_events[user] += 1
    st.user_ips[user].add(ip)
    st.ip_users[ip].add(user)
    if country and outcome != "failure":
        st.user_countries[user].add(country)
    if loc and outcome != "failure":
        st.last_geo[user] = (t, loc, country, ip)
    if client:
        st.org_clients[ds].add(client)
    st.org_events[ds] += 1
    return sig

def run(events):
    """events: [(event_id, doc)] in any order -> (alerts, scored) where scored = [(id, doc, signals, score)]."""
    events = sorted((e for e in events if is_identity_event(e[1])), key=lambda e: e[1]["@timestamp"])
    st = State(); scored = []
    st.geo_ip, st.geo_net = geo_table(events)
    for eid, doc in events:
        sig = score(doc, st)
        scored.append((eid, doc, sig, sum(WEIGHTS[s] for s in set(sig))))
    return build_alerts(scored), scored

def strongest(signals):
    """Signal names, strongest first (weight, then how many events showed it)."""
    return sorted(signals, key=lambda x: (-WEIGHTS.get(x, 0), -signals[x]))

def build_alerts(scored):
    groups = collections.defaultdict(list)          # (user, ip) -> [[events]]
    for item in scored:
        doc = item[1]
        k = (get(doc, "user.name"), get(doc, "source.ip"))
        runs = groups[k]
        if runs and ts(doc["@timestamp"]) - ts(runs[-1][-1][1]["@timestamp"]) <= GAP:
            runs[-1].append(item)
        else:
            runs.append([item])
    alerts = []
    for (user, ip), runs in groups.items():
        flagged = False                         # this user + IP pair already raised an alert earlier
        for g in runs:
            top = max(s for *_, s in g)
            signals = collections.Counter(x for *_, sig, _ in g for x in set(sig))
            if top < ALERT_SCORE and not flagged:
                continue
            if top < ALERT_SCORE:               # the same suspicious source is active again
                signals["continued_activity"] += 1
                top = ALERT_SCORE
            flagged = True
            level = "critical" if top >= 6 else "high" if top >= 4 else "medium"
            sources = sorted({get(d, "event.dataset") for _, d, *_ in g})
            country = next((get(d, "source.geo.country_iso_code") for _, d, *_ in g if get(d, "source.geo.country_iso_code")), None)
            actions = collections.Counter(get(d, "event.action") for _, d, *_ in g)
            alerts.append(make_alert(
                "model:ueba",
                {"id": "model-ueba", "name": "ueba",
                 "title": f"Unusual activity for {user} from {ip}" + (f" ({country})" if country else "")
                          + ": " + ", ".join(x.replace("_", " ") for x in strongest(signals)[:3]),
                 "level": level,
                 "technique": [INFO[s][0] for s in signals], "tactic": [INFO[s][1] for s in signals]},
                [(eid, d) for eid, d, *_ in g],
                {"user": user, "source_ip": ip},
                observables=[ip], scores={"ueba": top},
                extra={"signals": dict(signals), "identity_sources": sources,
                       "outcomes": dict(collections.Counter(get(d, "event.outcome") or "unknown" for _, d, *_ in g)),
                       "actions": dict(actions.most_common(8))},
                sample=[f"{get(d, 'event.dataset')} {get(d, 'event.action')} {get(d, 'event.outcome') or ''} "
                        f"{get(d, 'cloud.service.name') or get(d, 'user_agent.original') or ''}".strip()
                        for _, d, *_ in g]))
    return alerts

def main():
    from opensearchpy import OpenSearch
    from opensearchpy.helpers import bulk, scan
    ap = argparse.ArgumentParser(); ap.add_argument("--dry-run", action="store_true"); a = ap.parse_args()
    es = OpenSearch(hosts=[OS_URL])
    q = {"query": {"bool": {"filter": [{"terms": {"event.dataset": DATASETS}}, {"exists": {"field": "user.name"}},
                                       {"exists": {"field": "source.ip"}}]}},
         "_source": {"excludes": ["event.original", "parsed", "winlog"]}}
    events = [(h["_id"], h["_source"]) for h in scan(es, index=SRC, query=q)]
    alerts, scored = run(events)
    print(f"{len(scored)} identity events ({len(events)} read), {sum(1 for *_, s in scored if s)} with signals, "
          f"{len(alerts)} alert(s)")
    for al in sorted(alerts, key=lambda x: x["@timestamp"]):
        print(f"  {al['rule']['level']:8} {al['@timestamp'][11:19]} {al['entity']['user']:14} {al['entity']['source_ip']:16} "
              f"{al['event_count']:5} events  {', '.join(al['signals'])}")
    if alerts and not a.dry_run:
        es.indices.put_index_template(name="alerts", body=TEMPLATE)
        bulk(es, ({"_index": DST, "_id": al["alert_id"], "_source": al} for al in alerts))
        print(f"written to '{DST}'")

if __name__ == "__main__":
    main()
