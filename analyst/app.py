"""Analyst API + dashboard: incidents -> tickets (summary + playbook) -> analyst status.

  docker compose up -d analyst        then open http://localhost:8000

  GET   /api/incidents                 incidents by priority, with their ticket status
  GET   /api/incidents/{id}            incident, its alerts, its ticket (if any)
  POST  /api/incidents/{id}/ticket     create or regenerate the ticket (one model call, or the template)
  PATCH /api/tickets/{incident_id}     {"status": new|in_progress|closed|false_positive, "note": "..."}
  GET   /api/health                    store + model configuration
"""
import os
from fastapi import FastAPI, HTTPException
from fastapi.responses import FileResponse
from pydantic import BaseModel
import core

HERE = os.path.dirname(os.path.abspath(__file__))
# incident rule names -> the detector that produced them (everything else: the Sigma rules engine)
DETECTOR_OF = {"ueba": "model:ueba", "network_anomaly": "model:kitsune", "process_behavior": "model:process_behavior",
               "sigmahq": "sigmahq", "domurls": "model:domurls"}

def create_app(store=None, llm=None, use_env_llm=True):
    app = FastAPI(title="Hyades Convergence analyst")
    app.state.store = store or core.OpenSearchStore(os.environ.get("OPENSEARCH_URL", "http://localhost:9200"))
    app.state.llm = llm if llm is not None else (core.llm_from_env() if use_env_llm else None)

    @app.get("/")
    def dashboard():
        return FileResponse(os.path.join(HERE, "static", "index.html"))

    @app.get("/api/health")
    def health():
        llm = app.state.llm
        name = (f"{os.environ.get('LLM_PROVIDER')}/{os.environ.get('LLM_MODEL')}" if os.environ.get("LLM_PROVIDER")
                else type(llm).__name__) if llm else None
        return {"store": type(app.state.store).__name__, "model": name}

    @app.get("/api/incidents")
    def incidents():
        tickets = app.state.store.tickets_all()
        out = []
        for i in app.state.store.list_incidents():
            t = tickets.get(i["incident_id"])
            out.append({"incident_id": i["incident_id"], "title": i["title"], "priority": i["priority"],
                        "window": i["window"], "entity": i.get("entity"), "alert_count": i.get("alert_count"),
                        "event_count": i.get("event_count"), "rules": i.get("rules", []),
                        "detectors": sorted({DETECTOR_OF.get(r, "sigma-rules") for r in i.get("rules", [])}),
                        "ticket": {"status": t["status"], "ticket_id": t["ticket_id"]} if t else None})
        return out

    def get_incident(iid):
        inc = app.state.store.incident(iid)
        if not inc:
            raise HTTPException(404, f"no incident {iid}")
        return inc

    @app.get("/api/incidents/{iid}")
    def incident(iid: str):
        inc = get_incident(iid)
        alerts = app.state.store.alerts_of(inc)
        return {"incident": inc, "alerts": alerts, "ticket": app.state.store.ticket(iid),
                "explain": core.explain(inc, alerts), "d3fend_names": core.D3FEND}

    @app.post("/api/incidents/{iid}/ticket")
    def ticket(iid: str):
        inc = get_incident(iid)
        report = core.build_report(inc, app.state.store.alerts_of(inc), app.state.llm)
        t = core.make_ticket(inc, report, app.state.store.ticket(iid))
        app.state.store.save_ticket(t)
        return t

    class Update(BaseModel):
        status: str | None = None
        note: str | None = None

    @app.patch("/api/tickets/{iid}")
    def update(iid: str, u: Update):
        t = app.state.store.ticket(iid)
        if not t:
            raise HTTPException(404, "create the ticket first")
        if u.status:
            if u.status not in core.STATUSES:
                raise HTTPException(422, f"status must be one of {core.STATUSES}")
            t["status"] = u.status
        if u.note:
            t.setdefault("analyst_notes", []).append({"at": core.now(), "text": u.note[:2000]})
        t["updated"] = core.now()
        app.state.store.save_ticket(t)
        return t

    return app

if os.environ.get("ANALYST_NO_AUTOSTART") != "1":
    app = create_app()
