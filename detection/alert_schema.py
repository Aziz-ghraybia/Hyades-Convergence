"""The one alert format, shared by every detector (engine.py, process_model.py, sigmahq_job.py, and any
model added later). Detectors build alerts with make_alert(); tests check them with validate().
Field meanings: docs/ALERT_SCHEMA.md.
"""
import datetime as dt, hashlib, re

SCHEMA_VERSION = 1
LEVELS = ("low", "medium", "high", "critical")
MAX_EVIDENCE = 100
TECHNIQUE = re.compile(r"^T\d{4}(\.\d{3})?$")

def alert_id(detector, rule_name, entity, start, first_event):
    """Deterministic: re-running a detector on the same data overwrites instead of duplicating.
    The first evidence event is part of the key, so two alerts at the same second on the same
    entity (two accounts created at once) never collide and overwrite each other."""
    key = "|".join([detector, rule_name, entity.get("source_ip") or entity.get("host") or "", start, str(first_event)])
    return "ALR-" + hashlib.sha1(key.encode()).hexdigest()[:16].upper()

def make_alert(detector, rule, events, entity, *, ioc=(), observables=(), scores=None, extra=None, created=None,
               sample=None, event_count=None):
    """
    detector  e.g. "sigma-rules", "model:process_behavior", "sigmahq"
    rule      {name, title, level, technique[], tactic[]} + optional id, description
    events    [(event_id, doc)] behind the alert, in time order (doc = soc-enriched _source)
    entity    {host, user, actor, source_ip}: only non-empty values are kept
                user  = the account the activity is ABOUT (created, logged on, ran the process)
                actor = the account that DID it, when the log says so (e.g. 4720's Subject)
    extra     detector-specific fields (matched_rules, indicators, distinct, group ...)
    sample    up to 3 readable strings for analysts (default: the first raw events)
    event_count  total events behind the alert when `events` is only a stored sample (network sensor:
              hundreds of thousands of packets, evidence keeps 100); default len(events)
    """
    if not events:
        raise ValueError("an alert needs at least one event")
    docs = [d for _, d in events]
    start, end = docs[0]["@timestamp"], docs[-1]["@timestamp"]
    entity = {k: v for k, v in entity.items() if v}
    level = rule["level"] if rule["level"] in LEVELS else "medium"
    alert = {
        "schema_version": SCHEMA_VERSION,
        "alert_id": alert_id(detector, rule["name"], entity, start, events[0][0]),
        "@timestamp": start,
        "created": created or dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z"),
        "status": "new",
        "detector": detector,
        "rule": {"id": rule.get("id") or rule["name"], "name": rule["name"], "title": rule["title"], "level": level,
                 "description": rule.get("description", ""),
                 "technique": sorted({t for t in rule.get("technique", []) if t}),
                 "tactic": sorted({t for t in rule.get("tactic", []) if t})},
        "window": {"start": start, "end": end},
        "entity": entity,
        "event_count": max(event_count or 0, len(events)),
        "max_criticality": max((d.get("asset", {}).get("max_criticality") or 0) for d in docs),
        "ioc": sorted(set(ioc)),
        "observables": sorted(set(observables)),
        "evidence": {"event_ids": [i for i, _ in events][:MAX_EVIDENCE],
                     "sample": [str(x)[:2000] for x in (sample if sample is not None else
                                [d.get("event", {}).get("original") or "" for d in docs])][:3]},
        "scores": dict(scores or {}),
    }
    if extra:
        clash = set(extra) & set(alert)
        if clash:
            raise ValueError(f"extra fields would overwrite core fields: {sorted(clash)}")
        alert.update(extra)
    return alert

def _iso(s):
    try:
        dt.datetime.fromisoformat(str(s).replace("Z", "+00:00")); return True
    except ValueError:
        return False

def validate(alert):
    """-> list of problems (empty = valid)."""
    p = []
    req = {"schema_version": int, "alert_id": str, "@timestamp": str, "created": str, "status": str, "detector": str,
           "rule": dict, "window": dict, "entity": dict, "event_count": int, "max_criticality": int,
           "ioc": list, "observables": list, "evidence": dict, "scores": dict}
    for k, t in req.items():
        if not isinstance(alert.get(k), t):
            p.append(f"{k}: missing or not {t.__name__}")
    if p:
        return p
    if not alert["alert_id"].startswith("ALR-"):
        p.append("alert_id: must start with ALR-")
    r = alert["rule"]
    for k in ("name", "title", "level"):
        if not r.get(k):
            p.append(f"rule.{k}: missing")
    if r.get("level") not in LEVELS:
        p.append(f"rule.level: {r.get('level')!r} not in {LEVELS}")
    bad = [t for t in r.get("technique", []) if not TECHNIQUE.match(t)]
    if bad:
        p.append(f"rule.technique: not ATT&CK ids: {bad}")
    if not all(_iso(alert["window"].get(k)) for k in ("start", "end")):
        p.append("window: start/end must be ISO times")
    elif alert["window"]["start"] > alert["window"]["end"]:
        p.append("window: start after end")
    if not (alert["entity"].get("host") or alert["entity"].get("source_ip")):
        p.append("entity: needs host or source_ip (the incident grouping key)")
    unknown = set(alert["entity"]) - {"host", "user", "actor", "source_ip"}
    if unknown:
        p.append(f"entity: unknown keys {sorted(unknown)}")
    ids = alert["evidence"].get("event_ids")
    if not isinstance(ids, list) or not ids:
        p.append("evidence.event_ids: must be a non-empty list")
    elif alert["event_count"] < len(ids):
        p.append("event_count smaller than evidence")
    return p

TEMPLATE = {"index_patterns": ["alerts*"], "template": {"settings": {"number_of_shards": 1, "number_of_replicas": 0},
  "mappings": {"properties": {
    "schema_version": {"type": "integer"}, "detector": {"type": "keyword"},
    "@timestamp": {"type": "date"}, "created": {"type": "date"}, "status": {"type": "keyword"},
    "window": {"properties": {"start": {"type": "date"}, "end": {"type": "date"}}},
    "rule": {"properties": {"id": {"type": "keyword"}, "name": {"type": "keyword"}, "level": {"type": "keyword"},
                            "technique": {"type": "keyword"}, "tactic": {"type": "keyword"}}},
    "entity": {"properties": {"host": {"type": "keyword"}, "user": {"type": "keyword"}, "actor": {"type": "keyword"},
                              "source_ip": {"type": "ip"}}},
    "event_count": {"type": "integer"}, "max_criticality": {"type": "integer"},
    "ioc": {"type": "keyword"}, "observables": {"type": "keyword"},
    "evidence": {"properties": {"event_ids": {"type": "keyword"}}},
    "matched_rules": {"type": "object", "enabled": False},
    "intel": {"properties": {"checked_at": {"type": "date"}, "mode": {"type": "keyword"},
              "indicators": {"type": "object", "enabled": False},
              "reputation": {"properties": {"verdict": {"type": "keyword"}, "reasons": {"type": "text"}}}}}}}}}
