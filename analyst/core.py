"""Incident -> analyst ticket: summary + response playbook.

One deterministic lookup (ATT&CK technique -> playbook template, NIST SP 800-61 phases, MITRE D3FEND)
and one language-model call that turns the incident and those templates into a readable summary and a
checklist personalised with the incident's hosts, users and IPs. Not agentic: no loop, no tool choice.

The model is reached through LangChain, so the provider is a setting (.env):
  LLM_PROVIDER   groq | openai | google_genai | anthropic | ollama   (empty = no model: template report)
  LLM_MODEL      e.g. llama-3.3-70b-versatile, gpt-4o-mini, gemini-2.0-flash, claude-haiku-4-5
  plus the provider's key (GROQ_API_KEY, OPENAI_API_KEY, GOOGLE_API_KEY, ANTHROPIC_API_KEY)
The model only sees the incident JSON built here (no raw logs). Its output is checked: playbook steps
may only cite D3FEND ids from the templates; anything unusable falls back to the template report.
"""
import collections, datetime as dt, json, os, re

HERE = os.path.dirname(os.path.abspath(__file__))
PLAYBOOKS = json.load(open(os.path.join(HERE, "playbooks.json")))
STATUSES = ("new", "in_progress", "closed", "false_positive")
PHASE_ORDER = {"analysis": 0, "containment": 1, "eradication": 2, "recovery": 3}

def now():
    return dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")

# ------------------------------------------------------------------ context
def incident_context(incident, alerts):
    """What the model sees: the incident and a compact view of its alerts (titles, entities, counts,
    detector-specific highlights, up to 3 evidence samples each). No raw logs beyond those samples."""
    users = sorted({a.get("entity", {}).get("user") for a in alerts if a.get("entity", {}).get("user")})
    hosts = sorted({a.get("entity", {}).get("host") for a in alerts if a.get("entity", {}).get("host")})
    ips = sorted({a.get("entity", {}).get("source_ip") for a in alerts if a.get("entity", {}).get("source_ip")})
    compact = []
    for a in sorted(alerts, key=lambda a: a["window"]["start"])[:20]:
        c = {"detector": a.get("detector"), "rule": a["rule"].get("title"), "level": a["rule"].get("level"),
             "window": a["window"], "entity": a.get("entity"), "events": a.get("event_count"),
             "techniques": a["rule"].get("technique", []), "samples": a.get("evidence", {}).get("sample", [])[:3]}
        for k in ("signals", "indicators", "protocols", "anomalous_packets", "packets", "outcomes"):
            if a.get(k):
                c[k] = a[k]
        if a.get("matched_rules"):
            c["matched_rules"] = [m.get("title") for m in a["matched_rules"]][:8]
        if a.get("intel", {}).get("reputation"):
            c["reputation"] = a["intel"]["reputation"].get("verdict")
        compact.append(c)
    return {"incident_id": incident["incident_id"], "title": incident["title"],
            "priority": incident["priority"], "window": incident["window"], "entity": incident.get("entity"),
            "hosts": hosts, "users": users, "source_ips": ips, "techniques": incident.get("technique", []),
            "corroborated": incident.get("corroborated"), "compromise": incident.get("compromise_indicator"),
            "event_count": incident.get("event_count"), "alerts": compact}

# ------------------------------------------------------------------ playbooks
def playbook_for(techniques, ctx):
    """Technique ids -> ordered, de-duplicated playbook steps with placeholders filled from the incident."""
    fill = {"host": ", ".join(ctx["hosts"]) or "the affected system",
            "user": ", ".join(ctx["users"]) or "the affected account",
            "users": ", ".join(ctx["users"]) or "the affected accounts",
            "source_ip": (" / " if ctx["hosts"] else "") + ", ".join(ctx["source_ips"]) if ctx["source_ips"] else ""}
    if not ctx["hosts"] and fill["source_ip"]:
        fill["host"] = ""
        fill["source_ip"] = ", ".join(ctx["source_ips"])
    seen, steps, used = set(), [], []
    for t in techniques or ["_default"]:
        key = t.split(".")[0] if t.split(".")[0] in PLAYBOOKS else "_default"
        if key in used:
            continue
        used.append(key)
        for s in PLAYBOOKS[key]["steps"]:
            text = s["text"].format(**fill).replace("  ", " ").strip()
            if text in seen:
                continue
            seen.add(text)
            steps.append({"phase": s["phase"], "text": text, "d3fend": s["d3fend"],
                          "technique": key if key != "_default" else None})
    steps.sort(key=lambda s: PHASE_ORDER.get(s["phase"], 9))
    return steps, used

# ------------------------------------------------------------------ reports
def template_report(ctx, steps):
    """No model: a factual summary assembled from the incident fields."""
    dets = collections.Counter(a["detector"] for a in ctx["alerts"])
    who = ", ".join(ctx["hosts"] + ctx["users"] + ctx["source_ips"]) or "unknown entity"
    summary = (f"{ctx['priority']['label'].capitalize()} incident on {who} between {ctx['window']['start']} and "
               f"{ctx['window']['end']}: {len(ctx['alerts'])} alert(s) from {', '.join(f'{d} ({n})' for d, n in dets.items())}, "
               f"{ctx['event_count']} event(s). ")
    summary += f"Techniques: {', '.join(ctx['techniques']) or 'none mapped'}. "
    if ctx.get("corroborated"):
        summary += "Independent detectors corroborate each other. "
    if ctx.get("compromise"):
        summary += "The activity succeeded (compromise indicator). "
    return {"summary": summary.strip(), "playbook": steps, "generated_by": "template"}

# LangChain prompt templates: literal braces are doubled ({{ }}); {incident} and {steps} are the variables
SYSTEM = """You are a SOC analyst assistant writing a ticket for a human analyst.
Use ONLY the facts in the incident JSON. Never invent hosts, users, IP addresses, times or counts.
Write in plain English for a junior analyst. Return ONLY a JSON object, no markdown, with keys:
  "summary": 3-6 sentences: what happened, on which entities, when, how confident (corroboration,
             detectors), and what the attacker achieved if the incident says so.
  "playbook": the template steps rewritten as concrete actions for THIS incident (name the hosts, users,
             IPs), in the same order; each item {{"phase": ..., "text": ..., "d3fend": [...]}}; keep each
             step's d3fend ids exactly as in the template, never add new ids; you may drop steps that do
             not apply and say why in "notes".
  "notes": short list of open questions or caveats for the analyst (may be empty)."""

HUMAN = """Incident JSON:
{incident}

Playbook template steps (from the ATT&CK -> D3FEND / NIST SP 800-61 library):
{steps}"""

def llm_from_env():
    """LangChain chat model from .env settings, or None when no provider is configured."""
    provider, model = os.environ.get("LLM_PROVIDER", "").strip(), os.environ.get("LLM_MODEL", "").strip()
    if not provider or not model:
        return None
    from langchain.chat_models import init_chat_model
    kwargs = {"temperature": 0.2, "timeout": 60, "max_retries": 2}
    if provider == "ollama":                        # local model through its OpenAI-compatible API
        provider, kwargs["base_url"] = "openai", os.environ.get("OLLAMA_URL", "http://host.docker.internal:11434/v1")
        kwargs["api_key"] = "ollama"
    return init_chat_model(model, model_provider=provider, **kwargs)

def parse_json(text):
    """The model's text -> dict; tolerates a fenced block or text around the JSON object."""
    text = re.sub(r"^```(?:json)?|```$", "", text.strip(), flags=re.M).strip()
    start, end = text.find("{"), text.rfind("}")
    return json.loads(text[start:end + 1]) if start >= 0 and end > start else json.loads(text)

def llm_report(ctx, steps, llm):
    """One LangChain call. -> (report, problems). Problems make the caller fall back to the template."""
    from langchain_core.prompts import ChatPromptTemplate
    chain = ChatPromptTemplate.from_messages([("system", SYSTEM), ("human", HUMAN)]) | llm
    out = chain.invoke({"incident": json.dumps(ctx, indent=1, default=str),
                        "steps": json.dumps([{k: s[k] for k in ("phase", "text", "d3fend")} for s in steps], indent=1)})
    data = parse_json(out.content if hasattr(out, "content") else str(out))
    problems = []
    allowed = {d for s in steps for d in s["d3fend"]}
    if not isinstance(data.get("summary"), str) or len(data["summary"]) < 40:
        problems.append("summary missing or too short")
    pb = []
    for s in data.get("playbook") or []:
        if not isinstance(s, dict) or not s.get("text"):
            continue
        ids = [d for d in s.get("d3fend") or [] if d in allowed]
        if len(ids) != len(s.get("d3fend") or []):
            problems.append(f"dropped D3FEND ids not in the templates: {sorted(set(s.get('d3fend') or []) - allowed)}")
        pb.append({"phase": s.get("phase") if s.get("phase") in PHASE_ORDER else "analysis", "text": str(s["text"])[:600],
                   "d3fend": ids})
    if not pb:
        problems.append("no usable playbook steps")
    # facts check: every IP address the model wrote must be one of the incident's
    known_ips = set(re.findall(r"\b\d{1,3}(?:\.\d{1,3}){3}\b", json.dumps(ctx)))
    written = set(re.findall(r"\b\d{1,3}(?:\.\d{1,3}){3}\b", data.get("summary", "") + " ".join(s["text"] for s in pb)))
    if written - known_ips:
        problems.append(f"invented IP addresses: {sorted(written - known_ips)}")
    report = {"summary": data.get("summary", ""), "playbook": pb, "notes": [str(n) for n in data.get("notes") or []][:8],
              "generated_by": "llm:" + (f"{os.environ['LLM_PROVIDER']}/{os.environ.get('LLM_MODEL', '')}"
                                        if os.environ.get("LLM_PROVIDER") else type(llm).__name__)}
    fatal = [p for p in problems if not p.startswith("dropped")]
    return report, problems, fatal

def build_report(incident, alerts, llm=None):
    """-> report dict. Uses the model when given and its output passes the checks, else the template."""
    ctx = incident_context(incident, alerts)
    steps, used = playbook_for(ctx["techniques"], ctx)
    base = {"playbook_templates": [k for k in used if k != "_default"] or ["_default"]}
    if llm is not None:
        try:
            report, problems, fatal = llm_report(ctx, steps, llm)
            if not fatal:
                return {**report, **base, "checks": problems}
            fallback_reason = "; ".join(fatal)
        except Exception as e:                       # network, quota, unparsable output: never block the ticket
            fallback_reason = f"{type(e).__name__}: {str(e)[:200]}"
        return {**template_report(ctx, steps), **base, "checks": [f"model output not used: {fallback_reason}"]}
    return {**template_report(ctx, steps), **base, "checks": []}

def make_ticket(incident, report, previous=None):
    """Ticket = incident snapshot + report + analyst fields (status and notes survive regeneration)."""
    prev = previous or {}
    return {"ticket_id": "TKT-" + incident["incident_id"][4:], "incident_id": incident["incident_id"],
            "title": incident["title"], "priority": incident["priority"], "entity": incident.get("entity"),
            "window": incident["window"], "technique": incident.get("technique", []),
            "status": prev.get("status", "new"), "analyst_notes": prev.get("analyst_notes", []),
            "created": prev.get("created", now()), "updated": now(), "report": report}

# ------------------------------------------------------------------ storage
class MemoryStore:
    """Tests and offline use: incidents, alerts and tickets in dicts."""
    def __init__(self, incidents=(), alerts=()):
        self.incidents = {i["incident_id"]: i for i in incidents}
        self.alerts = {a["alert_id"]: a for a in alerts}
        self.tickets = {}
    def list_incidents(self):
        return sorted(self.incidents.values(), key=lambda i: (-i["priority"]["score"], i["window"]["start"]))
    def incident(self, iid):
        return self.incidents.get(iid)
    def alerts_of(self, incident):
        return [self.alerts[a] for a in incident.get("alert_ids", []) if a in self.alerts]
    def ticket(self, iid):
        return self.tickets.get(iid)
    def tickets_all(self):
        return dict(self.tickets)
    def save_ticket(self, t):
        self.tickets[t["incident_id"]] = t

class OpenSearchStore(MemoryStore):
    """incidents / alerts written by the detection jobs; tickets in the 'tickets' index."""
    TEMPLATE = {"index_patterns": ["tickets*"], "template": {"settings": {"number_of_shards": 1, "number_of_replicas": 0},
        "mappings": {"properties": {"ticket_id": {"type": "keyword"}, "incident_id": {"type": "keyword"},
            "status": {"type": "keyword"}, "created": {"type": "date"}, "updated": {"type": "date"},
            "priority": {"properties": {"label": {"type": "keyword"}, "score": {"type": "integer"}}},
            "report": {"type": "object", "enabled": False}}}}}
    def __init__(self, url):
        from opensearchpy import OpenSearch
        self.es = OpenSearch(hosts=[url])
        self.es.indices.put_index_template(name="tickets", body=self.TEMPLATE)
    def _all(self, index, size=1000):
        if not self.es.indices.exists(index=index):
            return []
        return [h["_source"] for h in self.es.search(index=index, body={"size": size, "query": {"match_all": {}}})["hits"]["hits"]]
    def list_incidents(self):
        return sorted(self._all("incidents"), key=lambda i: (-i["priority"]["score"], i["window"]["start"]))
    # every job indexes its documents with the id as _id (alert_id, incident_id, ticket_id), so lookups go by _id:
    # exact, and independent of how the id fields themselves are mapped
    def _get(self, index, doc_id):
        if not self.es.indices.exists(index=index):
            return None
        r = self.es.mget(index=index, body={"ids": [doc_id]})["docs"]
        return r[0]["_source"] if r and r[0].get("found") else None
    def incident(self, iid):
        return self._get("incidents", iid)
    def alerts_of(self, incident):
        ids = incident.get("alert_ids", [])
        if not ids:
            return []
        return [d["_source"] for d in self.es.mget(index="alerts", body={"ids": ids})["docs"] if d.get("found")]
    def ticket(self, iid):
        return self._get("tickets", "TKT-" + iid[4:])
    def tickets_all(self):
        return {t["incident_id"]: t for t in self._all("tickets")}
    def save_ticket(self, t):
        self.es.index(index="tickets", id=t["ticket_id"], body=t, refresh=True)
