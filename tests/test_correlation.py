"""Phase 4 tests: correlation builds one incident, scores it, and stays quiet
on benign traffic."""

from __future__ import annotations

from datetime import datetime, timezone

import pytest

from sentinel.config import load_config
from sentinel.correlation import CorrelationEngine
from sentinel.detection import DetectionEngine
from sentinel.sigma import load_rules_from_dir
from sentinel.storage import Storage
from sentinel.winevents import normalize_windows_event
from tools.generate_logs import (
    ATTACKER_IP,
    build,
    generate_background,
)
import random


@pytest.fixture()
def cfg():
    return load_config()


@pytest.fixture()
def storage(tmp_path):
    s = Storage(tmp_path / "corr.db")
    yield s
    s.close()


def _run(events, storage, cfg):
    """Push raw generator records through detection + correlation."""
    engine = DetectionEngine(load_rules_from_dir("rules"))
    corr = CorrelationEngine(storage, cfg)
    for rec in events:
        ev = normalize_windows_event(
            event_id=int(rec["event_id"]),
            fields=rec["fields"],
            timestamp=datetime.fromisoformat(rec["timestamp"]),
            host=rec["host"],
        )
        storage.add_event(ev)
        dets = engine.evaluate(ev)
        for d in dets:
            storage.add_detection(d)
        setattr(ev, "_detections", dets)
        corr.process(ev)


def test_attack_forms_single_critical_incident(storage, cfg):
    events = build(count_background=150, seed=11, attack_offset_min=10)
    _run(events, storage, cfg)

    incidents = storage.list_incidents()
    assert len(incidents) == 1
    inc = incidents[0]
    assert inc.severity >= 90                       # critical
    assert inc.group_key == f"ip:{ATTACKER_IP}"
    for stage in ("brute_force", "valid_access", "privilege_escalation"):
        assert stage in inc.stages
    # timeline and detections captured
    assert len(inc.event_ids) >= 5
    assert "T1110" in inc.mitre                     # brute force technique


def test_stages_are_ordered(storage, cfg):
    events = build(count_background=50, seed=7, attack_offset_min=5)
    _run(events, storage, cfg)
    inc = storage.list_incidents()[0]
    order = ["recon", "brute_force", "valid_access", "execution",
             "persistence", "privilege_escalation"]
    positions = [order.index(s) for s in inc.stages]
    assert positions == sorted(positions)


def test_benign_traffic_raises_no_incident(storage, cfg):
    """A long run of normal background activity must not create an incident."""
    rng = random.Random(99)
    start = datetime(2026, 1, 1, 9, 0, tzinfo=timezone.utc)
    events = generate_background(start, 400, rng)
    _run(events, storage, cfg)
    assert storage.list_incidents() == []


def test_brute_force_threshold_respected(storage, cfg):
    """Fewer failures than the threshold, with no other stage, stays quiet."""
    base = datetime(2026, 1, 1, 9, 0, tzinfo=timezone.utc)
    events = []
    for i in range(5):  # below default threshold of 10
        events.append({
            "event_id": 4625,
            "timestamp": base.replace(second=i).isoformat(),
            "host": "WIN-VM",
            "fields": {"TargetUserName": "bob", "IpAddress": "10.0.0.66", "LogonType": "10"},
        })
    _run(events, storage, cfg)
    assert storage.list_incidents() == []
