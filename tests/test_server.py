"""Phase 2 integration tests: the FastAPI server end to end (TestClient).

Uses an isolated database via the SENTINEL_DB env var so it never touches the
real data/sentinel.db.
"""

from __future__ import annotations

import importlib
import os

import pytest
from fastapi.testclient import TestClient

from tools.generate_logs import build

API_KEY = "change-me-dev-key"


@pytest.fixture()
def client(tmp_path, monkeypatch):
    monkeypatch.setenv("SENTINEL_DB", str(tmp_path / "server.db"))
    # import after env is set; reload so module-level state is fresh
    import server.app as app_module
    importlib.reload(app_module)
    with TestClient(app_module.app) as c:
        yield c


def _attack_payload():
    events = build(count_background=80, seed=3, attack_offset_min=5)
    return {
        "agent_id": "agent-test",
        "host": "WIN-VM",
        "os": "Windows 10",
        "events": [
            {
                "event_id": int(r["event_id"]),
                "timestamp": r["timestamp"],
                "host": r["host"],
                "fields": r["fields"],
            }
            for r in events
        ],
    }


def test_health_starts_empty(client):
    r = client.get("/health")
    assert r.status_code == 200
    assert r.json()["events"] == 0


def test_ingest_requires_api_key(client):
    r = client.post("/ingest", json=_attack_payload())
    assert r.status_code == 401


def test_full_flow_ingest_detect_correlate_respond(client):
    r = client.post("/ingest", json=_attack_payload(), headers={"X-API-Key": API_KEY})
    assert r.status_code == 200
    body = r.json()
    assert body["ingested"] > 0
    assert body["detections"] > 0
    assert body["incidents_touched"] == 1

    # incident formed
    incs = client.get("/incidents").json()
    assert len(incs) == 1
    inc = incs[0]
    assert inc["severity"] >= 90
    assert "privilege_escalation" in inc["stages"]

    # detail has a timeline and detections
    detail = client.get(f"/incidents/{inc['incident_id']}").json()
    assert len(detail["timeline"]) >= 5
    assert len(detail["detections"]) >= 3

    # respond contains the incident
    resp = client.post(f"/incidents/{inc['incident_id']}/respond",
                       headers={"X-API-Key": API_KEY}).json()
    assert resp["status"] == "blocked"
    assert any(a["action"] == "block_ip" and a["target"] == "10.0.0.66"
               for a in resp["actions"])

    # search by attacker IP finds events
    hits = client.get("/search", params={"src_ip": "10.0.0.66"}).json()
    assert len(hits) > 0


def test_hosts_registered(client):
    client.post("/ingest", json=_attack_payload(), headers={"X-API-Key": API_KEY})
    hosts = client.get("/hosts").json()
    assert any(h["host"] == "WIN-VM" for h in hosts)
