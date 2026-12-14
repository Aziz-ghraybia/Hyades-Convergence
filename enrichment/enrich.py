"""Pure enrichment logic (no Kafka, no OpenSearch) so it can be unit-tested.

enrich_record(rec, ctx) takes one record as Fluent Bit wrote it to Kafka
(envelope fields + parser fields + 'raw') and returns an ECS-style document with
IOC / asset / technique-hint context attached.
"""
import csv, ipaddress, json, os, re
try:
    import tldextract                  # in the enrichment image; optional for running the tests elsewhere
except ImportError:
    tldextract = None

DATA = os.path.join(os.path.dirname(os.path.abspath(__file__)), "data")

# ---------------------------------------------------------------- context
def _rows(path):
    with open(path, newline="") as f:
        lines = (l for l in f if l.strip() and not l.lstrip().startswith("#"))
        yield from csv.DictReader(lines)

def short_host(h):
    return (h or "").strip().lower().split(".")[0]

class Context:
    def __init__(self, data_dir=DATA):
        self.assets_by_host, self.assets_by_ip = {}, {}
        for r in _rows(os.path.join(data_dir, "assets.csv")):
            a = {"role": r["role"], "criticality": int(r["criticality"] or 1),
                 "owner": r["owner"], "cves": [c for c in r["cves"].split(";") if c]}
            if r["hostname"]:
                a["name"] = r["hostname"].lower()
                self.assets_by_host[r["hostname"].lower()] = a
            if r["ip"]:
                self.assets_by_ip[r["ip"]] = a
        # IOCs: generated public feeds first, hand-curated ioc.csv last so it wins on conflicts
        feeds = os.path.join(data_dir, "feeds")
        self.ioc = {}
        for path in (os.path.join(feeds, "ioc_feeds.csv"), os.path.join(data_dir, "ioc.csv")):
            if os.path.exists(path):
                for r in _rows(path):
                    self.ioc[r["indicator"].lower()] = r
        self.networks = Networks(_rows(os.path.join(feeds, "ioc_networks.csv"))
                                 if os.path.exists(os.path.join(feeds, "ioc_networks.csv")) else [])
        self.attack_names = _json(os.path.join(feeds, "attack_techniques.json"))
        self.cve = merge_cve(_json(os.path.join(data_dir, "cve_context.json")),
                             _json(os.path.join(feeds, "cve_catalog.json")), self.attack_names)
        self.feeds_meta = _json(os.path.join(feeds, "manifest.json"), keep_meta=True)
        self.hints = _json(os.path.join(data_dir, "technique_hints.json"))

def _json(path, keep_meta=False):
    if not os.path.exists(path):
        return {}
    with open(path) as f:
        return {k: v for k, v in json.load(f).items() if keep_meta or not k.startswith("_")}

def merge_cve(analyst, catalog, attack_names):
    """Hand-written cve_context.json + synced feeds/cve_catalog.json -> one entry per CVE.
    Synced facts (description, CWE, CVSS, KEV, EPSS) replace the hand-written ones. ATT&CK comes
    from the CTID expert mapping when the CVE has one, otherwise the analyst's choice is kept and
    labelled as such. Without feeds this is exactly the old behaviour."""
    out = {}
    for cve in set(analyst) | set(catalog):
        a, c = analyst.get(cve, {}), catalog.get(cve, {})
        e = {**a, **{k: v for k, v in c.items() if k not in ("attack", "attack_basis")}}
        # one shape per field, whatever the source: OpenSearch rejects a field that is an object in one
        # document and a string in another (hand-written CAPEC ids are strings, synced ones objects)
        e["capec"] = [x if isinstance(x, dict) else {"id": x, "source": "analyst"} for x in e.get("capec", [])]
        if not e["capec"]:
            e.pop("capec")
        if c.get("attack"):
            e["attack"] = sorted({m["technique"] for m in c["attack"]})
            e["attack_detail"] = c["attack"]
            e["attack_basis"] = c["attack_basis"]
        elif a.get("attack"):
            e["attack_detail"] = [{"technique": t, "name": attack_names.get(t, {}).get("name"),
                                   "tactics": attack_names.get(t, {}).get("tactics", [])} for t in a["attack"]]
        out[cve] = e
    return out

class Networks:
    """CIDR blocklist lookup: sorted integer ranges + bisect, O(log n) per IP."""
    def __init__(self, rows):
        import bisect
        self._bisect = bisect
        ranges = []
        for r in rows:
            try:
                n = ipaddress.ip_network(r["cidr"].strip(), strict=False)
            except ValueError:
                continue
            ranges.append((n.version, int(n.network_address), int(n.broadcast_address), r))
        ranges.sort(key=lambda x: (x[0], x[1]))
        self.ranges = ranges
        self.keys = [(v, s) for v, s, _, _ in ranges]
    def __len__(self):
        return len(self.ranges)
    def match(self, ip):
        try:
            a = ipaddress.ip_address(ip)
        except ValueError:
            return None
        i = self._bisect.bisect_right(self.keys, (a.version, int(a))) - 1
        if i >= 0:
            v, start, end, row = self.ranges[i]
            if v == a.version and start <= int(a) <= end:
                return row
        return None

# ---------------------------------------------------------------- helpers
def is_private(ip):
    try:
        return ipaddress.ip_address(ip).is_private
    except ValueError:
        return False

def valid_ip(ip):
    try:
        ipaddress.ip_address(ip); return True
    except ValueError:
        return False

def to_int(v):
    try: return int(v)
    except (TypeError, ValueError): return None

def put(d, path, value):
    """put(doc, 'source.ip', x): sets nested key, skips empty values."""
    if value in (None, "", "-"):
        return
    cur = d
    keys = path.split(".")
    for k in keys[:-1]:
        cur = cur.setdefault(k, {})
    cur[keys[-1]] = value

# ---------------------------------------------------------------- per-source ECS mapping
ASA_ENDPOINT = re.compile(r"(\w+):(\d{1,3}(?:\.\d{1,3}){3})/(\d+)")

def map_cisco_asa(r, doc):
    msg = r.get("message", "")
    put(doc, "event.code", r.get("msg_id"))
    put(doc, "event.severity", to_int(r.get("severity")))
    put(doc, "host.name", r.get("log_host") or r.get("host"))
    eps = ASA_ENDPOINT.findall(msg)
    # Heuristic: first endpoint mentioned = initiator, second = target
    # (true for 106023 'Deny ... src X dst Y', 302013/302014 Built/Teardown, 305012 translations).
    if len(eps) >= 1:
        put(doc, "source.ip", eps[0][1]); put(doc, "source.port", to_int(eps[0][2]))
    if len(eps) >= 2:
        put(doc, "destination.ip", eps[1][1]); put(doc, "destination.port", to_int(eps[1][2]))
    m = re.match(r"(Deny|Built|Teardown)\s+(\w+)?", msg)
    if m:
        put(doc, "event.action", m.group(1).lower())
        put(doc, "network.transport", (m.group(2) or "").lower() if m.group(2) and m.group(2).lower() in ("tcp", "udp", "icmp") else None)
    doc["event"]["category"] = ["network"]
    vpn = ASA_VPN_USER.search(msg) or ASA_DAP_USER.search(msg)
    if vpn:                                     # AnyConnect VPN: who connects from where
        user, ip = vpn.group(1), vpn.group(2)
        put(doc, "user.name", user.lower())
        if valid_ip(ip):
            put(doc, "source.ip", ip)
        code = r.get("msg_id")
        if code in ASA_VPN_ACTIONS:
            put(doc, "event.action", ASA_VPN_ACTIONS[code])
            doc["event"]["category"] = ["authentication", "session"] if code == "722051" else ["session"]
        assigned = re.search(r"Address <([^>]+)> assigned", msg)
        if assigned:
            put(doc, "vpn.assigned_ip", assigned.group(1))

ASA_VPN_USER = re.compile(r"User <([^>]+)> IP <([^>]+)>")
ASA_DAP_USER = re.compile(r"DAP: User ([^,]+), Addr ([^,]+),")
ASA_VPN_ACTIONS = {"722051": "vpn-session-start", "716002": "vpn-session-end", "716058": "vpn-session-lost",
                   "722037": "vpn-connection-closed", "734001": "vpn-access-policy"}

def _win_field(msg, section, label):
    """Value of 'label' inside the block that follows 'section:' in a Windows message."""
    m = re.search(re.escape(section) + r":(.*?)(?:\n\n|\Z)", msg, re.S)
    if not m:
        return None
    n = re.search(re.escape(label) + r":\s*([^\n]*)", m.group(1))
    return n.group(1).strip() if n else None

def _pid(v):
    """Windows writes process ids in hex (0x2d14) in most events and in decimal in 5156/5157."""
    try:
        return int(v, 16) if v and v.lower().startswith("0x") else int(v) if v else None
    except ValueError:
        return None

def map_windows_process(msg, code, doc):
    """The process behind a Windows Security event (ECS process.*), so detectors and DeepLog can tell
    'svchost.exe connected' from 'powershell.exe connected'."""
    if code == "4688":
        exe, pid = _win_field(msg, "Process Information", "New Process Name"), _win_field(msg, "Process Information", "New Process ID")
        parent = _win_field(msg, "Process Information", "Creator Process Name")
        put(doc, "process.parent.executable", parent)
        put(doc, "process.parent.name", parent.split("\\")[-1] if parent else None)
        put(doc, "process.parent.pid", _pid(_win_field(msg, "Process Information", "Creator Process ID")))
        put(doc, "process.command_line", _win_field(msg, "Process Information", "Process Command Line") or None)
    elif code in ("5156", "5157", "5158"):
        exe, pid = _win_field(msg, "Application Information", "Application Name"), _win_field(msg, "Application Information", "Process ID")
        put(doc, "network.direction", (_win_field(msg, "Network Information", "Direction") or "").lower() or None)
    else:
        sect = "Process Information" if "Process Information:" in msg else "Process"
        exe, pid = _win_field(msg, sect, "Process Name"), _win_field(msg, sect, "Process ID")
    if exe and exe != "-":
        put(doc, "process.executable", exe)
        put(doc, "process.name", exe.split("\\")[-1])
        put(doc, "process.pid", _pid(pid))

def map_windows(r, doc):
    msg = r.get("message", "")
    put(doc, "event.code", r.get("event_code"))
    put(doc, "event.action", (r.get("task_category") or "").strip().lower())
    kw = r.get("keywords", "")
    if "Audit Success" in kw: doc["event"]["outcome"] = "success"
    elif "Audit Failure" in kw: doc["event"]["outcome"] = "failure"
    put(doc, "host.name", r.get("computer") or r.get("host"))
    code = r.get("event_code")
    user = None
    if code in ("4624", "4625"):
        sect = "New Logon" if code == "4624" else "Account For Which Logon Failed"
        user = _win_field(msg, sect, "Account Name")
        put(doc, "winlog.logon.type", _win_field(msg, "Logon Information", "Logon Type")
            or _win_field(msg, "Logon Type", "Logon Type"))
        ip = _win_field(msg, "Network Information", "Source Network Address")
        if ip and valid_ip(ip):
            put(doc, "source.ip", ip)
    elif code in ("4720", "4726", "4738"):
        user = _win_field(msg, "New Account", "Account Name") or _win_field(msg, "Target Account", "Account Name")
        put(doc, "winlog.actor.user", _win_field(msg, "Subject", "Account Name"))
    elif code in ("4728", "4732", "4756"):
        user = _win_field(msg, "Member", "Security ID") or _win_field(msg, "Member", "Account Name")
        put(doc, "group.name", _win_field(msg, "Group", "Group Name"))
        put(doc, "winlog.actor.user", _win_field(msg, "Subject", "Account Name"))
    else:
        user = _win_field(msg, "Subject", "Account Name")
    map_windows_process(msg, code, doc)
    user = user or r.get("win_user")
    if user and "\\" in user:          # 'FYODOR-L\\svcvnc' -> name svcvnc, domain FYODOR-L,
        dom, user = user.split("\\", 1)   # so 4720 and 4732 for the same account agree on user.name
        put(doc, "user.domain", dom)
    put(doc, "user.name", user)
    doc["event"]["category"] = ["authentication"] if code in ("4624", "4625", "4648", "4672") else ["iam"] if code in ("4720","4726","4728","4732","4738","4756") else ["host"]

SSH_PATTERNS = [
    (re.compile(r"Failed (\w+) for (?:invalid user )?(\S+) from (\S+) port (\d+)"), "ssh_failed_password", "failure"),
    (re.compile(r"Accepted (\w+) for (\S+) from (\S+) port (\d+)"), "ssh_accepted", "success"),
]
SSH_INVALID = re.compile(r"Invalid user (\S*) from (\S+)(?: port (\d+))?")
SSH_ANY_IP = re.compile(r"from (\d{1,3}(?:\.\d{1,3}){3}) port (\d+)")

def map_linux(r, doc):
    msg = r.get("message", "")
    put(doc, "host.name", r.get("log_host") or r.get("host"))
    put(doc, "process.name", r.get("process"))
    put(doc, "process.pid", to_int(r.get("pid")))
    doc["event"]["category"] = ["authentication"]
    for rx, action, outcome in SSH_PATTERNS:
        m = rx.search(msg)
        if m:
            put(doc, "event.action", action); doc["event"]["outcome"] = outcome
            put(doc, "user.name", m.group(2)); put(doc, "source.ip", m.group(3))
            put(doc, "source.port", to_int(m.group(4)))
            return
    m = SSH_INVALID.search(msg)
    if m:
        put(doc, "event.action", "ssh_invalid_user"); doc["event"]["outcome"] = "failure"
        put(doc, "user.name", m.group(1)); put(doc, "source.ip", m.group(2))
        put(doc, "source.port", to_int(m.group(3)))
        return
    m = SSH_ANY_IP.search(msg)
    if m:
        put(doc, "source.ip", m.group(1)); put(doc, "source.port", to_int(m.group(2)))
    if "sudo" in (r.get("process") or ""):
        doc["event"]["category"] = ["iam"]

def map_apache(r, doc):
    put(doc, "source.ip", r.get("src_ip"))
    put(doc, "user.name", r.get("user"))
    put(doc, "http.request.method", r.get("method"))
    put(doc, "url.original", r.get("url"))
    put(doc, "http.response.status_code", to_int(r.get("status")))
    put(doc, "http.response.body.bytes", to_int(r.get("bytes")))
    put(doc, "user_agent.original", r.get("user_agent"))
    put(doc, "http.version", (r.get("protocol") or "").replace("HTTP/", ""))
    put(doc, "host.name", r.get("host"))
    doc["event"]["category"] = ["web"]

# ---------------------------------------------------------------- Sysmon
SYSMON_ACTIONS = {"1": "process_creation", "2": "file_time_changed", "3": "network_connection",
                  "5": "process_terminated", "6": "driver_loaded", "7": "image_loaded",
                  "8": "create_remote_thread", "10": "process_access", "11": "file_create",
                  "12": "registry_key", "13": "registry_value_set", "14": "registry_rename",
                  "15": "file_stream_created", "22": "dns_query"}
SYSMON_CATEGORY = {"1": "process", "5": "process", "8": "process", "10": "process", "3": "network",
                   "22": "network", "2": "file", "11": "file", "15": "file", "6": "driver", "7": "library",
                   "12": "registry", "13": "registry", "14": "registry"}
ENC_FLAG = re.compile(r"\s-(?:e|ec|en|enc|enco|encod|encode|encoded|encodedc|encodedco|encodedcom|encodedcomm|"
                      r"encodedcomma|encodedcomman|encodedcommand)\s+([A-Za-z0-9+/=]{16,})", re.I)
NESTED_B64 = re.compile(r"FromBase64String\(\s*['\"]([A-Za-z0-9+/=]{16,})['\"]", re.I)
URL_RX = re.compile(r"\bhttps?://[^\s'\"<>)]+", re.I)
IP_RX = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")

def _xml_data(raw):
    import html
    return {k: html.unescape(v) for k, v in re.findall(r"<Data Name='([^']+)'>([^<]*)</Data>", raw or "")}

def _b64_text(b):
    """base64 -> text; PowerShell -enc is UTF-16LE, nested payloads are often UTF-8."""
    import base64, binascii
    try:
        data = base64.b64decode(b + "=" * (-len(b) % 4))
    except (binascii.Error, ValueError):
        return None
    for enc in ("utf-16-le", "utf-8"):
        try:
            t = data.decode(enc)
            if t and sum(c.isprintable() or c in "\r\n\t" for c in t) / len(t) > 0.9:
                return t
        except UnicodeDecodeError:
            continue
    return None

def decode_command(cmd):
    """Decode a PowerShell -EncodedCommand and any FromBase64String('...') inside it (one level).
    Returns (decoded text or None, [indicators found in the decoded text])."""
    m = ENC_FLAG.search(" " + (cmd or ""))
    if not m:
        return None, []
    text = _b64_text(m.group(1))
    if not text:
        return None, []
    layers = [text] + [t for t in (_b64_text(x) for x in NESTED_B64.findall(text)) if t]
    found, seen = [], set()
    for layer in layers:
        for u in URL_RX.findall(layer):
            if u not in seen:
                seen.add(u); found.append({"type": "url", "value": u})
            host = re.match(r"https?://([^/:]+)", u, re.I).group(1).lower()
            if host not in seen:
                seen.add(host); found.append({"type": "ip" if valid_ip(host) else "domain", "value": host})
        for ip in IP_RX.findall(layer):
            if valid_ip(ip) and ip not in seen:
                seen.add(ip); found.append({"type": "ip", "value": ip})
    return "\n----- nested -----\n".join(layers)[:8000], found

def map_sysmon(r, doc):
    d = _xml_data(r.get("raw"))
    code = r.get("event_code")
    # original Sysmon field names (Image, CommandLine, ParentImage, ...), as Sigma rules expect them;
    # stored, not indexed (mapping 'enabled: false'), read by detection/sigmahq_job.py
    doc["winlog"] = {"event_id": code, "channel": "Microsoft-Windows-Sysmon/Operational", "event_data": d}
    put(doc, "event.code", code)
    put(doc, "event.action", SYSMON_ACTIONS.get(code, f"sysmon_{code}"))
    doc["event"]["category"] = [SYSMON_CATEGORY.get(code, "host")]
    put(doc, "host.name", r.get("computer"))
    user = d.get("User")
    if user and "\\" in user:
        dom, user = user.split("\\", 1); put(doc, "user.domain", dom)
    put(doc, "user.name", user)
    put(doc, "process.entity_id", d.get("ProcessGuid"))
    put(doc, "process.pid", to_int(d.get("ProcessId")))
    img = d.get("Image")
    put(doc, "process.executable", img)
    put(doc, "process.name", img.split("\\")[-1] if img else None)
    put(doc, "process.command_line", d.get("CommandLine"))
    put(doc, "process.working_directory", d.get("CurrentDirectory"))
    put(doc, "process.integrity_level", d.get("IntegrityLevel"))
    for kv in (d.get("Hashes") or "").split(","):
        if "=" in kv:
            k, v = kv.split("=", 1); put(doc, f"process.hash.{k.strip().lower()}", v.strip().lower())
    put(doc, "process.parent.entity_id", d.get("ParentProcessGuid"))
    put(doc, "process.parent.pid", to_int(d.get("ParentProcessId")))
    pimg = d.get("ParentImage")
    put(doc, "process.parent.executable", pimg)
    put(doc, "process.parent.name", pimg.split("\\")[-1] if pimg else None)
    put(doc, "process.parent.command_line", d.get("ParentCommandLine"))
    if code == "3":
        put(doc, "source.ip", d.get("SourceIp")); put(doc, "source.port", to_int(d.get("SourcePort")))
        put(doc, "destination.ip", d.get("DestinationIp")); put(doc, "destination.port", to_int(d.get("DestinationPort")))
        put(doc, "destination.domain", d.get("DestinationHostname"))
        put(doc, "network.transport", (d.get("Protocol") or "").lower())
        put(doc, "network.direction", "outbound" if d.get("Initiated") == "true" else "inbound")
    put(doc, "file.path", d.get("TargetFilename"))
    put(doc, "registry.path", d.get("TargetObject"))
    put(doc, "registry.data.strings", d.get("Details"))
    put(doc, "dns.question.name", d.get("QueryName"))
    decoded, found = decode_command(d.get("CommandLine"))
    if decoded:
        put(doc, "process.command_line_decoded", decoded)
        doc.setdefault("threat", {})["extracted"] = found

# ---------------------------------------------------------------- cloud identity (JSON lines)
def _identity(doc, name):
    """'bgist@froth.ly' -> user.name 'bgist', user.domain 'froth.ly', user.email: the same short name the
    VPN (Cisco ASA) and the AWS IAM users carry, so one person lines up across sources."""
    if not name:
        return
    name = name.strip()
    if "@" in name:
        put(doc, "user.email", name.lower())
        name, dom = name.split("@", 1)
        put(doc, "user.domain", dom.lower())
    put(doc, "user.name", name.lower())

def map_azure_signin(d, doc):
    """Azure AD sign-in (ms:aad:signin)."""
    put(doc, "event.action", "sign-in")
    doc["event"]["category"] = ["authentication"]
    doc["event"]["outcome"] = "success" if d.get("loginStatus") == "Success" else "failure"
    put(doc, "event.code", str(d.get("signinErrorCode", "")))
    put(doc, "event.reason", d.get("failureReason"))
    _identity(doc, d.get("userPrincipalName"))
    put(doc, "user.full_name", d.get("userDisplayName"))
    put(doc, "source.ip", d.get("ipAddress"))
    loc, geo = d.get("location") or {}, d.get("geoCoordinates") or {}
    put(doc, "source.geo.country_iso_code", loc.get("country"))
    put(doc, "source.geo.city_name", loc.get("city"))
    put(doc, "source.geo.region_name", loc.get("state"))
    if geo.get("latitude") is not None and geo.get("longitude") is not None:
        doc.setdefault("source", {}).setdefault("geo", {})["location"] = {"lat": geo["latitude"], "lon": geo["longitude"]}
    dev = d.get("deviceInformation") or ""
    put(doc, "user_agent.original", dev or None)
    parts = [x for x in dev.split(";") if x]
    if len(parts) >= 2:
        put(doc, "user_agent.os.name", parts[-2]); put(doc, "user_agent.name", parts[-1])
    elif parts:
        put(doc, "user_agent.name", parts[-1])
    put(doc, "cloud.provider", "azure")
    put(doc, "cloud.service.name", d.get("appDisplayName"))

_O365_AUTH = {"UserLoggedIn", "UserLoginFailed"}

def map_o365(d, doc):
    """Office 365 management activity (ms:o365:management)."""
    op = d.get("Operation")
    put(doc, "event.action", op)
    wl = d.get("Workload") or ""
    doc["event"]["category"] = (["authentication"] if op in _O365_AUTH else ["file"] if wl in ("OneDrive", "SharePoint")
                                else ["configuration"] if op and "-" in op else ["web"])
    rs = str(d.get("ResultStatus") or "").lower()
    if rs:
        doc["event"]["outcome"] = "failure" if rs in ("failed", "false", "failure") else "success"
    uid = d.get("UserId")
    if uid and uid.lower() != "anonymous":
        _identity(doc, uid)
    ip = d.get("ClientIP") or d.get("ClientIPAddress") or ""
    m = re.match(r"^\[?([0-9a-fA-F:.]+?)\]?(?::(\d+))?$", ip)       # '1.2.3.4:40460', '[2001:db8::1]:443'
    if m and valid_ip(m.group(1)):
        put(doc, "source.ip", m.group(1))
    elif valid_ip(ip):
        put(doc, "source.ip", ip)
    put(doc, "user_agent.original", d.get("UserAgent"))
    put(doc, "cloud.provider", "microsoft365")
    put(doc, "cloud.service.name", wl)
    obj = d.get("ObjectId")
    if isinstance(obj, str) and obj.startswith("http"):
        put(doc, "url.original", obj)
    if isinstance(d.get("Parameters"), list):            # Exchange cmdlets: New-TransportRule, mailbox searches
        put(doc, "o365.parameters", "; ".join(f"{p.get('Name')}={p.get('Value')}" for p in d["Parameters"])[:4000])

def map_aws_cloudtrail(d, doc):
    """AWS CloudTrail API call (aws:cloudtrail)."""
    name, src = d.get("eventName"), d.get("eventSource") or ""
    put(doc, "event.action", name)
    put(doc, "event.provider", src)
    doc["event"]["category"] = (["authentication"] if name in ("ConsoleLogin", "GetCallerIdentity", "GetSessionToken")
                                else ["iam"] if src.startswith("iam.") else ["configuration"])
    doc["event"]["outcome"] = "failure" if d.get("errorCode") else "success"
    put(doc, "event.reason", d.get("errorCode"))
    ui = d.get("userIdentity") or {}
    user = ui.get("userName") or ((ui.get("sessionContext") or {}).get("sessionIssuer") or {}).get("userName") \
        or (ui.get("arn") or "").split("/")[-1] or ui.get("invokedBy")
    _identity(doc, user)
    put(doc, "user.id", ui.get("arn"))
    put(doc, "cloudtrail.identity_type", ui.get("type"))
    put(doc, "cloudtrail.access_key_id", ui.get("accessKeyId"))
    put(doc, "cloudtrail.error_message", (d.get("errorMessage") or "")[:500] or None)
    sip = d.get("sourceIPAddress") or ""
    if valid_ip(sip):
        put(doc, "source.ip", sip)
    else:
        put(doc, "source.address", sip)                 # 'AWS Internal', 'lambda.amazonaws.com'
    put(doc, "user_agent.original", (d.get("userAgent") or "")[:500] or None)
    put(doc, "cloud.provider", "aws")
    put(doc, "cloud.region", d.get("awsRegion"))
    put(doc, "cloud.account.id", d.get("recipientAccountId") or ui.get("accountId"))

def _net_side(doc, side, ip, mac, port):
    if ip and valid_ip(ip):
        put(doc, f"{side}.ip", ip)
    put(doc, f"{side}.mac", mac)
    put(doc, f"{side}.port", to_int(port))

def map_network_packets(d, doc):
    """An anomalous packet forwarded by the network sensor (Kitsune decided it should not stay)."""
    put(doc, "event.action", "anomalous-packet")
    doc["event"]["category"] = ["network"]
    kind = d.get("kind") or ""
    put(doc, "network.protocol", kind)
    put(doc, "network.transport", kind.split("/")[0].split("-")[0] or None)
    put(doc, "network.bytes", to_int(d.get("frame.len")))
    _net_side(doc, "source", d.get("ip.src") or d.get("ipv6.src") or d.get("arp.src.proto_ipv4"), d.get("eth.src"),
              d.get("tcp.srcport") or d.get("udp.srcport"))
    _net_side(doc, "destination", d.get("ip.dst") or d.get("ipv6.dst") or d.get("arp.dst.proto_ipv4"), d.get("eth.dst"),
              d.get("tcp.dstport") or d.get("udp.dstport"))
    doc["kitsune"] = {"rmse": d.get("kitsune.rmse"), "threshold": d.get("kitsune.threshold"),
                      "capture": d.get("capture"), "packet": d.get("seq")}

def map_network_summary(d, doc):
    """One device's traffic over 30 minutes, as counted by the network sensor (most packets stay there)."""
    put(doc, "event.action", "traffic-summary")
    doc["event"]["category"] = ["network"]
    put(doc, "event.start", d.get("window_start")); put(doc, "event.end", d.get("window_end"))
    dev = d.get("device") or ""
    if valid_ip(dev):
        put(doc, "source.ip", dev)
    else:
        put(doc, "source.mac", dev)
    put(doc, "network.packets", to_int(d.get("packets")))
    doc["kitsune"] = {"anomalous": to_int(d.get("anomalous")), "forwarded": to_int(d.get("forwarded")),
                      "protocols": d.get("protocols") or "", "threshold": d.get("kitsune.threshold"),
                      "capture": d.get("capture")}

# registrable domain ('ws014.coinhive.com' -> 'coinhive.com') from the Public Suffix List snapshot that
# ships with tldextract: no download at run time. Internal names ('sepmserver.localdomain', AWS host
# names, bare IPs) have no public suffix and give ''.
_TLD = tldextract.TLDExtract(suffix_list_urls=(), cache_dir=None) if tldextract else None

PRIVATE_SUFFIXES = {"arpa", "local", "localdomain", "internal", "lan", "home", "corp", "localhost"}

def registered_domain(name):
    name = (name or "").strip().lower().rstrip(".")
    if not name or valid_ip(name) or name.rsplit(".", 1)[-1] in PRIVATE_SUFFIXES:
        return ""
    if _TLD:
        return _TLD(name).top_domain_under_public_suffix
    parts = name.split(".")             # without tldextract: last two labels (wrong for co.uk and the like)
    return ".".join(parts[-2:]) if len(parts) > 1 and parts[-1].isalpha() and len(parts[-1]) > 1 else ""

def map_dns(d, doc):
    """A DNS lookup seen by the network sensor (Splunk Stream): who asked, which name, what came back."""
    put(doc, "event.action", "dns-query")
    doc["event"]["category"] = ["network"]
    put(doc, "network.protocol", "dns")
    put(doc, "network.transport", (d.get("transport") or "").lower() or None)
    _net_side(doc, "source", d.get("src_ip"), d.get("src_mac"), d.get("src_port"))
    _net_side(doc, "destination", d.get("dest_ip"), d.get("dest_mac"), d.get("dest_port"))
    q = d.get("query") or []
    q = [q] if isinstance(q, str) else q
    qt = d.get("query_type") or []
    qt = [qt] if isinstance(qt, str) else qt
    if q:
        name = str(q[0]).lower().rstrip(".")
        put(doc, "dns.question.name", name)
        put(doc, "dns.question.registered_domain", registered_domain(name) or None)
    put(doc, "dns.question.type", qt[0] if qt else None)
    put(doc, "dns.response_code", d.get("reply_code"))
    ips = d.get("host_addr") or []
    ips = [ips] if isinstance(ips, str) else ips
    resolved = [ip for ip in ips if valid_ip(ip)]
    if resolved:
        put(doc, "dns.resolved_ip", resolved[:10])

JSON_MAPPERS = {"azure_signin": map_azure_signin, "o365": map_o365, "aws_cloudtrail": map_aws_cloudtrail,
                "network_packets": map_network_packets, "network_summary": map_network_summary, "dns": map_dns}

MAPPERS = {"cisco_asa": map_cisco_asa, "windows_security": map_windows,
           "linux_auth": map_linux, "apache_access": map_apache, "sysmon": map_sysmon}

# fields consumed above; everything else the parser produced is preserved under 'parsed.*'
OBSERVER_SOURCES = {"cisco_asa"}

ENVELOPE = {"sourcetype", "host", "source_ip", "event_time", "raw", "@timestamp", "event_id"}

# ---------------------------------------------------------------- enrichment
def doc_id(rec, fallback):
    """OpenSearch _id for an enriched event: the replay's event_id when present."""
    return rec.get("event_id") or fallback

def enrich_record(rec, ctx):
    ds = rec.get("sourcetype", "unknown")
    doc = {"@timestamp": rec.get("event_time"),
           "event": {"dataset": ds, "original": rec.get("raw")},
           "observer": {"ip": rec.get("source_ip")}}
    if rec.get("event_id"):
        doc["event"]["id"] = rec["event_id"]
    mapper = MAPPERS.get(ds)
    parsed_ok = mapper is not None and (rec.get("message") is not None or rec.get("src_ip") is not None
                                        or (ds == "sysmon" and rec.get("event_code") is not None))
    if mapper and parsed_ok:
        mapper(rec, doc)
    if ds in JSON_MAPPERS:
        # cloud services: the log collector is not a host the activity happened on
        put(doc, "observer.hostname", rec.get("host"))
        try:
            data = json.loads(rec.get("raw") or "")
            parsed_ok = isinstance(data, dict)
        except ValueError:
            parsed_ok = False
        if parsed_ok:
            JSON_MAPPERS[ds](data, doc)
    elif "name" not in doc.get("host", {}):
        put(doc, "host.name", rec.get("host"))
    # keep every parser field we did not map, so nothing is lost
    doc["parsed"] = {k: v for k, v in rec.items() if k not in ENVELOPE and v not in (None, "")}
    doc["enrichment"] = {"parsed_ok": bool(parsed_ok)}

    # drop non-IP strings so the OpenSearch 'ip' mapping never rejects a document
    for p in ("source", "destination"):
        ip = doc.get(p, {}).get("ip")
        if ip and not valid_ip(ip):
            doc[p].pop("ip")

    # --- 1. IOC match: every IP / domain-ish value we extracted ------------
    matches = []
    for field in ("source.ip", "destination.ip"):
        a, b = field.split(".")
        v = doc.get(a, {}).get(b)
        if v and v.lower() in ctx.ioc:
            i = ctx.ioc[v.lower()]
            matches.append({"field": field, "indicator": v, "type": i["type"],
                            "source": i["source"], "severity": i["severity"]})
        net = ctx.networks.match(v) if v and not is_private(v) else None
        if net and not any(m["field"] == field for m in matches):
            matches.append({"field": field, "indicator": v, "type": "network", "network": net["cidr"],
                            "source": net["source"], "severity": net["severity"]})
    # domains: exact host or any parent domain, dict lookups only (no scan of the whole list)
    url = doc.get("url", {})
    host = url.get("domain") or (re.match(r"^[a-z]+://([^/:?#]+)", url.get("original", ""), re.I) or [None, None])[1]
    dfield = "url.domain"
    if not host and doc.get("dns", {}).get("question", {}).get("name"):
        host, dfield = doc["dns"]["question"]["name"], "dns.question.name"
    if host:
        parts = host.lower().split(".")
        for j in range(len(parts) - 1):
            cand = ".".join(parts[j:])
            i = ctx.ioc.get(cand)
            if i and i["type"] == "domain":
                matches.append({"field": dfield, "indicator": cand, "type": "domain",
                                "source": i["source"], "severity": i["severity"]})
                break
    # indicators decoded out of an encoded command (Sysmon) are matched too
    extracted = doc.get("threat", {}).get("extracted", [])
    for x in extracted:
        v = x["value"].lower()
        hit = ctx.ioc.get(v) or (ctx.networks.match(v) if x["type"] == "ip" and not is_private(v) else None)
        if hit:
            matches.append({"field": "threat.extracted", "indicator": x["value"], "type": x["type"],
                            "source": hit["source"], "severity": hit["severity"]})
    doc["threat"] = {"ioc_match": bool(matches), "matches": matches, **({"extracted": extracted} if extracted else {})}

    # --- 2. Asset context -----------------------------------------------------
    # For firewall events the host is the firewall itself (the device that observed the
    # traffic), not a party to it. It is kept as 'observer' and left out of max_criticality,
    # otherwise every firewall event would inherit the firewall's criticality.
    asset = {}
    host = short_host(doc.get("host", {}).get("name"))
    if host in ctx.assets_by_host:
        asset["observer" if ds in OBSERVER_SOURCES else "host"] = ctx.assets_by_host[host]
    for role, ip in (("source", doc.get("source", {}).get("ip")), ("destination", doc.get("destination", {}).get("ip"))):
        if ip:
            doc.setdefault(role, {})["is_private"] = is_private(ip)
            if ip in ctx.assets_by_ip:
                asset[role] = ctx.assets_by_ip[ip]
    crit = [a["criticality"] for k, a in asset.items() if k != "observer"]
    if crit:
        asset["max_criticality"] = max(crit)
    doc["asset"] = asset

    # --- 3. Vulnerability context: CVEs on involved assets -> CAPEC -> ATT&CK ---
    vulns = []
    for k, a in asset.items():
        if isinstance(a, dict) and k != "observer":
            for cve in a.get("cves", []):
                vulns.append({"cve": cve, **ctx.cve.get(cve, {})})
    if vulns:
        doc["vulnerability"] = vulns

    # --- 4. Technique hint (cheap rule lookup) ------------------------------------
    table = ctx.hints.get(ds, {})
    key = doc["event"].get("code") if ds == "windows_security" else doc["event"].get("action")
    if key in table:
        doc["threat"]["technique_hint"] = table[key]
    return doc
