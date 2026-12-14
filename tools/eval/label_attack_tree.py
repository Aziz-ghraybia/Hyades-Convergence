"""Label attack processes in Sysmon data. Roots: every encoded-PowerShell launch, and every process that
connects to a known attacker C2 address (Sysmon event 3). Attack = roots and all their descendants
(ProcessGuid -> ParentProcessGuid tree). Prints the tree, writes the list of attack ProcessGuids.
  python3 tools/eval/label_attack_tree.py sysmon.ndjson attack_guids.json [--c2 45.77.53.176]
The C2 address is the one decoded from the stager command line (enrichment, threat.extracted). Without
it, the scheduled-task PowerShell that beacons to the C2 (started by Task Scheduler, -c not -enc) is missed.
Limits: an attacker action outside these trees is labelled benign."""
import json, re, sys, collections
F = lambda name, raw: (re.search(rf"<Data Name='{name}'>([^<]*)</Data>", raw) or [None, None])[1]
args = [a for a in sys.argv[1:] if not a.startswith("--")]
c2 = set(sys.argv[sys.argv.index("--c2") + 1].split(",")) if "--c2" in sys.argv else set()
args = [a for a in args if a not in c2]
procs = {}; beacons = collections.Counter()
for l in open(args[0]):
    e = json.loads(l); r = e["raw"]
    if "<EventID>3</EventID>" in r and F("DestinationIp", r) in c2:
        beacons[F("ProcessGuid", r)] += 1
    if "<EventID>1</EventID>" not in r: continue
    p = {k: F(k, r) for k in ("ProcessGuid", "ParentProcessGuid", "Image", "CommandLine", "ParentImage", "User", "UtcTime")}
    p["host"] = e["host"]; procs[p["ProcessGuid"]] = p
roots = [g for g, p in procs.items() if (p["Image"] or "").lower().endswith("powershell.exe") and re.search(r"\s-(e|en|enc|enco|encodedcommand)\s", (p["CommandLine"] or "").lower())]
print("encoded powershell launches:", len(roots))
extra = [g for g in beacons if g in procs and g not in roots]
print(f"processes connecting to C2 {sorted(c2)}:", len(beacons), "of which new roots:", len(extra))
for g in extra: p = procs[g]; print(" ", p["UtcTime"], p["host"], "parent:", p["ParentImage"], beacons[g], "connections", (p["CommandLine"] or "")[:80])
roots += extra
for g in roots: p = procs[g]; print(" ", p["UtcTime"], p["host"], p["User"], "parent:", p["ParentImage"], (p["CommandLine"] or "")[:90])
kids = collections.defaultdict(list)
for g, p in procs.items(): kids[p["ParentProcessGuid"]].append(g)
mal = set(); stack = list(roots)
while stack:
    g = stack.pop()
    if g in mal: continue
    mal.add(g); stack += kids.get(g, [])
print("descendants (incl roots):", len(mal))
for g in sorted(mal, key=lambda g: procs[g]["UtcTime"]):
    p = procs[g]; print(" ", p["UtcTime"][11:19], p["host"][:9], (p["Image"] or "").split("\\")[-1], "|", (p["CommandLine"] or "")[:100])
json.dump(sorted(mal), open(args[1], "w"))
