"""FastAPI application: ingestion, detection, alert triage and dashboard."""
from __future__ import annotations

from collections import Counter
from pathlib import Path
from threading import Lock
from typing import Literal

from fastapi import FastAPI, HTTPException
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

from . import __version__
from .engine import load_rules, run_detection
from .investigation import build_context
from .models import Alert, Event
from .parsers import ParseError, parse_auto
from . import wazuh as wz
from .simulate import SCENARIOS

STATIC = Path(__file__).parent / "static"
MAX_INGEST_CHARS = 2_000_000
WAZUH_ID_BASE = 100_000  # keeps Wazuh alert ids distinct from lab-engine alert ids


def _enrich_4688(ev: Event, hit: dict) -> None:
    """Fill process fields from Windows Security 4688 field names (newProcessName etc.).

    soc_lab.wazuh maps Sysmon field names (image/parentImage/user); native 4688 events use
    different names and Wazuh stores backslashes doubled, so normalise them here.
    """
    ed = hit.get("_source", {}).get("data", {}).get("win", {}).get("eventdata", {})
    fix = lambda v: (v or "").replace("\\\\", "\\").strip('"')
    ev.process = ev.process or fix(ed.get("newProcessName"))
    ev.parent_process = ev.parent_process or fix(ed.get("parentProcessName"))
    ev.user = ev.user or ed.get("subjectUserName", "")
    ev.command_line = fix(ev.command_line)


class Store:
    """Thread-safe in-memory store. Detection is re-run over all events on ingest."""

    def __init__(self) -> None:
        self.lock = Lock()
        self.rules = load_rules()
        self.reset()

    def reset(self) -> None:
        self.events: list[Event] = []
        self.alerts: list[Alert] = []          # lab-engine alerts (re-generated on ingest)
        self.wazuh_alerts: list[Alert] = []    # imported from Wazuh (preserved across ingests)
        self.wazuh_seen: set[str] = set()
        self.sources: Counter = Counter()

    def all_alerts(self) -> list[Alert]:
        return self.alerts + self.wazuh_alerts

    def import_wazuh(self, hits: list[dict]) -> int:
        """Add Wazuh indexer hits as events + alerts (deduplicated by document id)."""
        added = 0
        with self.lock:
            for hit in reversed(hits):  # oldest first
                doc_id = hit.get("_id", "")
                if doc_id in self.wazuh_seen:
                    continue
                self.wazuh_seen.add(doc_id)
                ev, al = wz.hit_to_event_alert(hit, len(self.events) + 1, WAZUH_ID_BASE + len(self.wazuh_alerts) + 1)
                _enrich_4688(ev, hit)
                self.events.append(ev)
                self.wazuh_alerts.append(al)
                self.sources["wazuh"] += 1
                added += 1
        return added

    def ingest(self, events: list[Event], label: str) -> int:
        with self.lock:
            offset = len(self.events)
            for i, e in enumerate(events, start=offset + 1):
                e.id = i
            self.events.extend(events)
            self.sources[label] += len(events)
            triage = {(a.rule_id, tuple(a.event_ids)): a for a in self.alerts}
            fresh = run_detection(self.events, self.rules)
            for a in fresh:  # keep analyst triage across re-detection
                old = triage.get((a.rule_id, tuple(a.event_ids)))
                if old:
                    a.status, a.classification, a.notes = old.status, old.classification, old.notes
            self.alerts = fresh
            return len(events)


class IngestRequest(BaseModel):
    format: Literal["auto", "sysmon", "auth", "jsonl"] = "auto"
    text: str = Field(min_length=1, max_length=MAX_INGEST_CHARS)


class TriageRequest(BaseModel):
    status: Literal["new", "investigating", "resolved"] | None = None
    classification: Literal["unclassified", "true_positive", "false_positive", "benign"] | None = None
    note: str | None = Field(default=None, max_length=2000)


def create_app() -> FastAPI:
    app = FastAPI(title="SOC Home Lab", version=__version__)
    store = Store()
    app.state.store = store

    @app.get("/api/health")
    def health():
        return {"status": "ok", "version": __version__}

    @app.post("/api/ingest")
    def ingest(req: IngestRequest):
        try:
            events = parse_auto(req.text, req.format)
        except ParseError as exc:
            raise HTTPException(400, str(exc))
        if not events:
            raise HTTPException(422, "no recognisable events found in input")
        n = store.ingest(events, f"upload:{req.format}")
        return {"ingested": n, "total_events": len(store.events), "total_alerts": len(store.all_alerts())}

    @app.get("/api/simulations")
    def simulations():
        return [{"name": k, "format": v[0]} for k, v in SCENARIOS.items()]

    @app.post("/api/simulate/{name}")
    def simulate(name: str):
        if name not in SCENARIOS:
            raise HTTPException(404, "unknown simulation")
        fmt, fn = SCENARIOS[name]
        n = store.ingest(parse_auto(fn(), fmt), f"simulation:{name}")
        return {"ingested": n, "total_events": len(store.events), "total_alerts": len(store.all_alerts()),
                "note": "Synthetic log lines only; nothing is executed."}

    @app.post("/api/reset")
    def reset():
        with store.lock:
            store.reset()
        return {"status": "reset"}

    @app.get("/api/events")
    def events(host: str | None = None, category: str | None = None, q: str | None = None, limit: int = 200):
        limit = max(1, min(limit, 1000))
        out = [e for e in store.events
               if (not host or e.host == host) and (not category or e.category == category)
               and (not q or q.lower() in (e.command_line + e.process + e.user + e.action + e.src_ip).lower())]
        return [e.to_dict() for e in out[:limit]]

    @app.get("/api/alerts")
    def alerts(severity: str | None = None, tactic: str | None = None, status: str | None = None):
        return [a.to_dict() for a in store.all_alerts()
                if (not severity or a.severity == severity) and (not tactic or a.tactic == tactic)
                and (not status or a.status == status)]

    def _alert(alert_id: int) -> Alert:
        for a in store.all_alerts():
            if a.id == alert_id:
                return a
        raise HTTPException(404, "alert not found")

    @app.get("/api/alerts/{alert_id}")
    def alert_detail(alert_id: int):
        return build_context(_alert(alert_id), store.events)

    @app.patch("/api/alerts/{alert_id}")
    def triage(alert_id: int, req: TriageRequest):
        a = _alert(alert_id)
        if req.status:
            a.status = req.status
        if req.classification:
            a.classification = req.classification
        if req.note:
            a.notes.append(req.note)
        return a.to_dict()

    @app.get("/api/stats")
    def stats():
        al = store.all_alerts()
        return {"events": len(store.events), "alerts": len(al),
                "by_severity": dict(Counter(a.severity for a in al)),
                "by_tactic": dict(Counter(a.tactic for a in al)),
                "by_technique": dict(Counter(f"{a.technique_id} {a.technique}" for a in al)),
                "by_status": dict(Counter(a.status for a in al)),
                "hosts": sorted({e.host for e in store.events}), "sources": dict(store.sources)}

    @app.get("/api/wazuh/status")
    def wazuh_status():
        cfg = wz.WazuhConfig.from_env()
        if not cfg.configured:
            return {"configured": False, "detail": "Set WAZUH_* environment variables (see .env.example)."}
        try:
            info = wz.manager_info(cfg)
        except wz.WazuhError as exc:
            return {"configured": True, "reachable": False, "detail": str(exc)}
        return {"configured": True, "reachable": True, "manager_version": info.get("api_version"),
                "imported_alerts": len(store.wazuh_alerts)}

    @app.post("/api/wazuh/sync")
    def wazuh_sync(scope: Literal["custom", "all"] = "custom", limit: int = 200):
        """Import alerts from the Wazuh indexer. scope=custom imports only lab rules (ids 1001xx)."""
        cfg = wz.WazuhConfig.from_env()
        if not cfg.configured:
            raise HTTPException(503, "Wazuh integration not configured (set WAZUH_* environment variables)")
        try:
            hits = wz.fetch_alerts(cfg, size=limit, rule_prefix="1001" if scope == "custom" else None)
        except wz.WazuhError as exc:
            raise HTTPException(502, str(exc))
        added = store.import_wazuh(hits)
        return {"fetched": len(hits), "imported": added, "total_alerts": len(store.all_alerts())}

    @app.get("/api/rules")
    def rules():
        return [{k: r[k] for k in ("id", "title", "type", "severity", "technique", "description")}
                for r in store.rules]

    app.mount("/static", StaticFiles(directory=STATIC), name="static")

    @app.get("/")
    def index():
        return FileResponse(STATIC / "index.html")

    return app


app = create_app()
