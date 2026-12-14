"""Process-behavior signal (benchmarking track, ported to the pipeline and to real data).

Scores Sysmon process-creation events (event.dataset=sysmon, event.code=1) from soc-enriched
with weighted indicators, then groups flagged events per host into alerts in the 'alerts'
index. The incident stage treats it as one more independent signal on the host.

Origin: the benchmark's rules (encoded PowerShell, Office/browser parent -> shell, per-host
rarity) scored F1 0.89 on synthetic data and 0.22 on real BOTS v3 Sysmon: Edge's
browser_broker.exe was not a known parent, and per-host rarity cannot fire when the attacker
runs a tool 36 times. The indicators below are standard published detections (each has a
public Sigma rule); rarity is now fleet-wide (an executable seen on a single host, outside
system folders) and is only a supporting signal.

Score of an event = sum of the weights of its indicators; flagged at >= FLAG (2), so a weak
signal alone (whoami, netstat, a rare binary) never fires.

  python process_model.py            score, write alerts
  python process_model.py --dry-run  score and print, write nothing
"""
import argparse, collections, datetime as dt, os, re
from alert_schema import make_alert, TEMPLATE

FLAG = 2
GAP = 30 * 60          # flagged events on one host closer than this form one alert

SHELLS = {"powershell.exe", "pwsh.exe", "cmd.exe", "wscript.exe", "cscript.exe", "mshta.exe",
          "rundll32.exe", "regsvr32.exe", "bitsadmin.exe", "certutil.exe"}
DOC_OR_BROWSER = {"winword.exe", "excel.exe", "powerpnt.exe", "outlook.exe", "msaccess.exe", "mspub.exe",
                  "acrord32.exe", "chrome.exe", "msedge.exe", "browser_broker.exe", "microsoftedgecp.exe",
                  "iexplore.exe", "firefox.exe"}
AUTO_ELEVATE = {"fodhelper.exe", "computerdefaults.exe", "eventvwr.exe", "sdclt.exe", "slui.exe", "wsreset.exe"}
USER_WRITABLE = ("\\windows\\temp\\", "\\appdata\\local\\temp\\", "\\users\\public\\", "\\perflogs\\",
                 "\\$recycle.bin\\", "\\downloads\\")
SYSTEM_DIRS = ("c:\\windows\\", "c:\\program files\\", "c:\\program files (x86)\\", "c:\\programdata\\microsoft\\")
KNOWN_BINARIES = ["iexplore.exe", "svchost.exe", "explorer.exe", "lsass.exe", "csrss.exe", "winlogon.exe",
                  "services.exe", "spoolsv.exe", "taskhost.exe", "taskhostw.exe", "smss.exe", "conhost.exe",
                  "rundll32.exe", "dllhost.exe", "wininit.exe", "searchindexer.exe"]
ENC = re.compile(r"\s-(e|ec|en|enc\w*)\s+[A-Za-z0-9+/=]{16,}", re.I)

def trusted_dir(exe):
    """System / program folders, but not the writable temp folders that live inside them."""
    return exe.startswith(SYSTEM_DIRS) and not any(d in exe for d in USER_WRITABLE)

def _close(a, b):
    """Edit distance <= 2 (small strings), cheap."""
    if abs(len(a) - len(b)) > 2:
        return False
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        cur = [i]
        for j, cb in enumerate(b, 1):
            cur.append(min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + (ca != cb)))
        prev = cur
    return prev[-1] <= 2

# (id, weight, technique, tactic, test(p, ctx))   p = flattened process fields, lower-cased
INDICATORS = [
    ("encoded_powershell", 2, "T1059.001", "execution",
     lambda p, c: p["name"] in ("powershell.exe", "pwsh.exe") and (bool(ENC.search(" " + p["cmd"])) or p["decoded"])),
    ("hidden_powershell", 1, "T1564.003", "defense-evasion",
     lambda p, c: p["name"] in ("powershell.exe", "pwsh.exe") and re.search(r"-w(indowstyle)?\s+h(idden)?\b", p["cmd"])
     and re.search(r"-nop|-noni", p["cmd"])),
    ("doc_or_browser_spawns_shell", 3, "T1204.002", "execution",       # Sigma rates these 'high'

     lambda p, c: p["parent"] in DOC_OR_BROWSER and p["name"] in SHELLS),
    ("uac_bypass_autoelevate", 3, "T1548.002", "privilege-escalation",
     lambda p, c: p["parent"] in AUTO_ELEVATE and p["name"] in SHELLS),
    ("autoelevate_binary_from_shell", 2, "T1548.002", "privilege-escalation",
     lambda p, c: p["name"] in AUTO_ELEVATE and p["parent"] in SHELLS),
    ("account_created_cli", 3, "T1136.001", "persistence",
     lambda p, c: p["name"] in ("net.exe", "net1.exe") and re.search(r"\buser\b.*\s/add\b", p["cmd"])),
    ("admin_group_add_cli", 3, "T1098", "persistence",
     lambda p, c: p["name"] in ("net.exe", "net1.exe") and re.search(r"localgroup\s+\"?administrators\"?.*\s/add\b", p["cmd"])),
    ("scheduled_task_as_system", 2, "T1053.005", "persistence",
     lambda p, c: p["name"] == "schtasks.exe" and "/create" in p["cmd"] and re.search(r"/ru\s+\"?system", p["cmd"])),
    ("firewall_disabled", 3, "T1562.004", "defense-evasion",
     lambda p, c: p["name"] == "netsh.exe" and (re.search(r"advfirewall.*state\s+off", p["cmd"])
                                                or re.search(r"firewall.*opmode\s+(mode=)?disable", p["cmd"]))),
    ("exec_from_user_writable_dir", 2, "T1204.002", "execution",
     lambda p, c: any(d in p["exe"] for d in USER_WRITABLE)),
    ("masquerading_name", 2, "T1036.005", "defense-evasion",
     # only outside system folders: real System32 binaries with similar names (dasHost.exe ~ dllhost.exe,
     # OpenSSH ssh.exe ~ smss.exe) are not masquerading
     lambda p, c: bool(p["exe"]) and not trusted_dir(p["exe"])
     and (p["name"] in KNOWN_BINARIES or any(_close(p["name"], k) for k in KNOWN_BINARIES))),
    ("discovery_command", 1, "T1033", "discovery",
     lambda p, c: (p["name"] == "whoami.exe") or (p["name"] == "netstat.exe" and "-a" in p["cmd"])
     or p["name"] in ("systeminfo.exe", "nltest.exe") or (p["name"] in ("net.exe", "net1.exe") and "/domain" in p["cmd"])),
    ("rare_executable_fleetwide", 1, "T1204.002", "execution",
     lambda p, c: p["exe"] and not trusted_dir(p["exe"]) and len(c["hosts_by_exe"].get(p["exe"], ())) == 1),
]
INDICATOR_INFO = {i[0]: {"weight": i[1], "technique": i[2], "tactic": i[3]} for i in INDICATORS}

def flatten(doc):
    pr = doc.get("process", {})
    return {"name": (pr.get("name") or "").lower(), "exe": (pr.get("executable") or "").lower(),
            "cmd": (pr.get("command_line") or "").lower(), "decoded": bool(pr.get("command_line_decoded")),
            "parent": (pr.get("parent", {}).get("name") or "").lower()}

def fleet_context(docs):
    hosts = collections.defaultdict(set)
    for d in docs:
        exe = (d.get("process", {}).get("executable") or "").lower()
        if exe:
            hosts[exe].add(d.get("host", {}).get("name"))
    return {"hosts_by_exe": hosts}

def score(doc, ctx):
    """-> (score, [indicator ids])"""
    p = flatten(doc)
    hits = [i[0] for i in INDICATORS if i[4](p, ctx)]
    return sum(INDICATOR_INFO[h]["weight"] for h in hits), hits

def _t(s):
    return dt.datetime.fromisoformat(s.replace("Z", "+00:00")).timestamp()

def build_alerts(scored):
    """scored: [(doc_id, doc, score, hits)] of FLAGGED events -> alerts in the engine's schema."""
    by_host = collections.defaultdict(list)
    for x in scored:
        by_host[x[1].get("host", {}).get("name", "unknown")].append(x)
    alerts = []
    for host, items in by_host.items():
        items.sort(key=lambda x: _t(x[1]["@timestamp"]))
        groups, cur = [], [items[0]]
        for x in items[1:]:
            if _t(x[1]["@timestamp"]) - _t(cur[-1][1]["@timestamp"]) <= GAP:
                cur.append(x)
            else:
                groups.append(cur); cur = [x]
        groups.append(cur)
        for g in groups:
            hits = collections.Counter(h for x in g for h in x[3])
            top = max(x[2] for x in g)
            # high needs a strong behaviour (weight 3) or three different indicators; "temp folder + rare
            # binary" alone (an updater, Disk Cleanup's DismHost.exe) stays medium and does not escalate
            strong = any(INDICATOR_INFO[h]["weight"] >= 3 for h in hits)
            level = "high" if strong or len(hits) >= 3 else "medium"
            start, end = g[0][1]["@timestamp"], g[-1][1]["@timestamp"]
            users = collections.Counter(x[1].get("user", {}).get("name") for x in g if x[1].get("user", {}).get("name"))
            # IPs and domains decoded out of encoded commands (e.g. the C2 address): lookup.py checks them
            observables = sorted({e["value"] for x in g for e in x[1].get("threat", {}).get("extracted", [])
                                  if e["type"] in ("ip", "domain")})
            alerts.append(make_alert(
                "model:process_behavior",
                {"id": "model-process-behavior", "name": "process_behavior",
                 "title": "Suspicious process behavior (" + ", ".join(h for h, _ in hits.most_common(4)) + ")",
                 "level": level,
                 "technique": [INDICATOR_INFO[h]["technique"] for h in hits],
                 "tactic": [INDICATOR_INFO[h]["tactic"] for h in hits]},
                [(x[0], x[1]) for x in g],
                {"host": host, "user": users.most_common(1)[0][0] if users else None},
                ioc=[m["indicator"] for x in g for m in x[1].get("threat", {}).get("matches", [])],
                observables=observables, scores={"process_behavior": top},
                extra={"indicators": dict(hits), "max_event_score": top},
                sample=[x[1].get("process", {}).get("command_line") or "" for x in g]))
    return alerts

def run(docs_with_ids):
    """[(id, doc)] of Sysmon process-creation docs -> (alerts, per-event results)."""
    ctx = fleet_context(d for _, d in docs_with_ids)
    results = [(i, d, *score(d, ctx)) for i, d in docs_with_ids]
    flagged = [r for r in results if r[2] >= FLAG]
    return build_alerts(flagged), results

def main():
    from opensearchpy import OpenSearch
    from opensearchpy.helpers import scan, bulk
    ap = argparse.ArgumentParser(); ap.add_argument("--dry-run", action="store_true"); a = ap.parse_args()
    es = OpenSearch(hosts=[os.environ.get("OPENSEARCH_URL", "http://opensearch:9200")])
    q = {"query": {"bool": {"filter": [{"term": {"event.dataset": "sysmon"}}, {"term": {"event.code": "1"}}]}}}
    docs = [(h["_id"], h["_source"]) for h in scan(es, index=os.environ.get("SOURCE_INDEX", "soc-enriched"), query=q)]
    alerts, results = run(docs)
    flagged = sum(1 for r in results if r[2] >= FLAG)
    print(f"{len(docs)} process events, {flagged} flagged, {len(alerts)} alert(s)")
    for al in alerts:
        print(f"  {al['rule']['level']:7} {al['entity']['host']:22} {al['event_count']:>4} events  {','.join(al['rule']['technique'])}")
    if alerts and not a.dry_run:
        es.indices.put_index_template(name="alerts", body=TEMPLATE)
        bulk(es, ({"_index": "alerts", "_id": al["alert_id"], "_source": al} for al in alerts))
        print("written to 'alerts'")

if __name__ == "__main__":
    main()
