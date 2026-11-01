"""SentinelLog server (FastAPI).

Responsibilities:
  - receive events from agents (authenticated) and run them through the full
    detection/correlation/alerting pipeline
  - expose read endpoints the dashboard uses (events, incidents, hosts, search)
  - trigger response actions against an incident

A single process owns one Storage and one Pipeline. Because the correlation
engine holds in-memory sliding-window state, all pipeline processing is
serialized behind a lock so concurrent ingest requests can't corrupt it.
"""

from __future__ import annotations

import os
import threading
from contextlib import asynccontextmanager
from typing import Any, Optional

from fastapi import Depends, FastAPI, Header, HTTPException

from sentinel.config import load_config
from sentinel.models import Detection, Event, Incident, from_iso
from sentinel.pipeline import build_default_pipeline
from sentinel.response import ResponseManager
from sentinel.storage import Storage
from sentinel.winevents import normalize_windows_event

from .schemas import (
    IngestRequest,
    IngestResponse,
    RegisterRequest,
    RespondResponse,
)


class ServerState:
    """Holds the long-lived objects and the processing lock."""

    def __init__(self):
        self.cfg = load_config()
        # SENTINEL_DB lets tests (and ad-hoc runs) point at an isolated database
        # without editing config.
        db_path = os.environ.get("SENTINEL_DB") or self.cfg.resolve_path("database.path")
        self.storage = Storage(db_path)
        self.pipeline = build_default_pipeline(self.storage, self.cfg)
        self.response = ResponseManager(self.storage, self.cfg)
        self.api_key = str(self.cfg.get("server.agent_api_key", ""))
        self.lock = threading.Lock()
        self._listener = None

    def start_telegram_listener(self):
        """Start the Telegram Block-button listener if configured."""
        try:
            from .telegram_listener import TelegramListener
            tok = self.cfg.get("alerting.telegram.bot_token")
            chat = self.cfg.get("alerting.telegram.chat_id")
            channels = self.cfg.get("alerting.channels", []) or []
            if tok and chat and "telegram" in channels:
                self._listener = TelegramListener(
                    str(tok), str(chat), self.storage, self.response, self.lock
                )
                self._listener.start()
                print("server: telegram listener started")
        except Exception as exc:
            print(f"server: telegram listener not started: {exc}")

    def stop(self):
        if self._listener:
            self._listener.stop()
        self.storage.close()


state: Optional[ServerState] = None


@asynccontextmanager
async def lifespan(app: FastAPI):
    global state
    state = ServerState()
    state.start_telegram_listener()
    print(f"server: ready. events={state.storage.count_events()}")
    yield
    state.stop()


app = FastAPI(title="SentinelLog", version="0.1.0", lifespan=lifespan)


def require_api_key(x_api_key: str = Header(default="")) -> None:
    if not state or x_api_key != state.api_key:
        raise HTTPException(status_code=401, detail="invalid or missing API key")


# -- serializers ---------------------------------------------------------

def event_dict(ev: Event) -> dict[str, Any]:
    return {
        "event_id": ev.event_id,
        "timestamp": ev.timestamp.isoformat(),
        "host": ev.host,
        "source": ev.source,
        "event_type": ev.event_type,
        "target_user": ev.target_user,
        "src_ip": ev.src_ip,
        "outcome": ev.outcome,
        "fields": ev.fields,
    }


def detection_dict(d: Detection) -> dict[str, Any]:
    return {
        "detection_id": d.detection_id,
        "rule_id": d.rule_id,
        "rule_title": d.rule_title,
        "severity": d.severity,
        "event_id": d.event_id,
        "timestamp": d.timestamp.isoformat(),
        "mitre": d.mitre,
        "description": d.description,
    }


def incident_dict(inc: Incident) -> dict[str, Any]:
    return {
        "incident_id": inc.incident_id,
        "group_key": inc.group_key,
        "host": inc.host,
        "severity": inc.severity,
        "status": inc.status,
        "title": inc.title,
        "stages": inc.stages,
        "identifiers": inc.identifiers,
        "mitre": inc.mitre,
        "first_seen": inc.first_seen.isoformat(),
        "last_seen": inc.last_seen.isoformat(),
        "event_count": len(inc.event_ids),
        "detection_count": len(inc.detection_ids),
    }


# -- endpoints -----------------------------------------------------------

@app.get("/health")
def health():
    assert state
    return {
        "status": "ok",
        "events": state.storage.count_events(),
        "incidents": len(state.storage.list_incidents(limit=100000)),
        "hosts": len(state.storage.list_hosts()),
        "response_enabled": state.response.enabled,
    }


@app.post("/register", dependencies=[Depends(require_api_key)])
def register(req: RegisterRequest):
    assert state
    state.storage.register_host(req.host, req.agent_id, req.os)
    return {"status": "registered", "host": req.host}


@app.post("/ingest", response_model=IngestResponse, dependencies=[Depends(require_api_key)])
def ingest(req: IngestRequest):
    assert state
    state.storage.register_host(req.host, req.agent_id, req.os)

    detections = 0
    touched: set[str] = set()
    with state.lock:
        for raw in req.events:
            try:
                event = normalize_windows_event(
                    event_id=raw.event_id,
                    fields=raw.fields,
                    timestamp=from_iso(raw.timestamp),
                    host=raw.host or req.host,
                    raw=raw.raw,
                )
            except Exception as exc:
                print(f"ingest: skipping bad event: {exc}")
                continue
            state.pipeline.process(event)
            detections += len(getattr(event, "_detections", []) or [])
            inc = getattr(event, "_incident", None)
            if inc is not None:
                touched.add(inc.incident_id)

    return IngestResponse(
        ingested=len(req.events),
        detections=detections,
        incidents_touched=len(touched),
    )


@app.get("/events")
def events(limit: int = 100, host: Optional[str] = None):
    assert state
    return [event_dict(e) for e in state.storage.recent_events(limit=limit, host=host)]


@app.get("/search")
def search(
    q: Optional[str] = None,
    host: Optional[str] = None,
    src_ip: Optional[str] = None,
    target_user: Optional[str] = None,
    event_type: Optional[str] = None,
    limit: int = 200,
):
    assert state
    hits = state.storage.search_events(
        text=q, host=host, src_ip=src_ip, target_user=target_user,
        event_type=event_type, limit=limit,
    )
    return [event_dict(e) for e in hits]


@app.get("/incidents")
def incidents(status: Optional[str] = None, limit: int = 100):
    assert state
    return [incident_dict(i) for i in state.storage.list_incidents(limit=limit, status=status)]


@app.get("/incidents/{incident_id}")
def incident_detail(incident_id: str):
    assert state
    inc = state.storage.get_incident(incident_id)
    if inc is None:
        raise HTTPException(status_code=404, detail="incident not found")
    dets = state.storage.get_detections(inc.detection_ids)
    timeline = []
    for eid in inc.event_ids:
        ev = state.storage.get_event(eid)
        if ev:
            timeline.append(event_dict(ev))
    timeline.sort(key=lambda e: e["timestamp"])
    actions = [a.to_row() for a in state.storage.actions_for_incident(incident_id)]
    return {
        "incident": incident_dict(inc),
        "detections": [detection_dict(d) for d in dets],
        "timeline": timeline,
        "actions": actions,
    }


@app.post("/incidents/{incident_id}/respond", response_model=RespondResponse,
          dependencies=[Depends(require_api_key)])
def respond(incident_id: str):
    assert state
    inc = state.storage.get_incident(incident_id)
    if inc is None:
        raise HTTPException(status_code=404, detail="incident not found")
    with state.lock:
        actions = state.response.respond_to_incident(inc)
    return RespondResponse(
        incident_id=incident_id,
        status=inc.status,
        actions=[a.to_row() for a in actions],
    )


@app.get("/hosts")
def hosts():
    assert state
    return state.storage.list_hosts()
