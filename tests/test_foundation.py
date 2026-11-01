"""Phase 1 foundation tests: models, storage, FTS search, generator, pipeline."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone

import pytest

from sentinel.models import Event
from sentinel.pipeline import Pipeline
from sentinel.storage import Storage
from sentinel.winevents import normalize_windows_event
from tools.generate_logs import build, ATTACKER_IP, ADMIN_USER


@pytest.fixture()
def storage(tmp_path):
    s = Storage(tmp_path / "test.db")
    yield s
    s.close()


def _mk_event(**kw) -> Event:
    base = dict(
        timestamp=datetime.now(timezone.utc),
        host="WIN-VM",
        source="Security",
        event_type="auth",
        fields={"EventID": 4625, "TargetUserName": "bob"},
        target_user="bob",
        src_ip="10.0.0.66",
        outcome="failure",
    )
    base.update(kw)
    return Event(**base)


def test_event_roundtrip(storage):
    ev = _mk_event()
    storage.add_event(ev)
    got = storage.get_event(ev.event_id)
    assert got is not None
    assert got.target_user == "bob"
    assert got.fields["EventID"] == 4625
    assert got.outcome == "failure"


def test_fulltext_search(storage):
    storage.add_event(_mk_event(src_ip="10.0.0.66"))
    storage.add_event(_mk_event(src_ip="192.168.1.5", target_user="alice", outcome="success"))

    hits = storage.search_events(text="alice")
    assert len(hits) == 1
    assert hits[0].target_user == "alice"


def test_structured_filters(storage):
    storage.add_event(_mk_event(src_ip="10.0.0.66"))
    storage.add_event(_mk_event(src_ip="10.0.0.99"))
    hits = storage.search_events(src_ip="10.0.0.66")
    assert len(hits) == 1
    assert hits[0].src_ip == "10.0.0.66"


def test_time_range_filter(storage):
    old = _mk_event(timestamp=datetime.now(timezone.utc) - timedelta(days=2))
    new = _mk_event(timestamp=datetime.now(timezone.utc))
    storage.add_event(old)
    storage.add_event(new)
    recent = storage.search_events(start=datetime.now(timezone.utc) - timedelta(hours=1))
    assert len(recent) == 1


def test_host_tracking(storage):
    storage.add_event(_mk_event())
    hosts = storage.list_hosts()
    assert any(h["host"] == "WIN-VM" and h["event_count"] >= 1 for h in hosts)


def test_generator_contains_attack_chain():
    events = build(count_background=100, seed=1, attack_offset_min=10)
    # brute force: many 4625 from the attacker IP
    bf = [e for e in events if e["event_id"] == 4625 and e["fields"].get("IpAddress") == ATTACKER_IP]
    assert len(bf) >= 20
    # a successful logon from the attacker IP
    success = [e for e in events if e["event_id"] == 4624 and e["fields"].get("IpAddress") == ATTACKER_IP]
    assert len(success) >= 1
    # privilege escalation: added to Administrators
    priv = [e for e in events if e["event_id"] == 4732]
    assert len(priv) >= 1


def test_pipeline_normalizes_and_stores(storage):
    events = build(count_background=20, seed=2, attack_offset_min=5)
    pipeline = Pipeline(storage)
    for rec in events:
        ev = normalize_windows_event(
            event_id=int(rec["event_id"]),
            fields=rec["fields"],
            timestamp=datetime.fromisoformat(rec["timestamp"]),
            host=rec["host"],
        )
        pipeline.process(ev)
    assert storage.count_events() == len(events)
    # the attacker's failed logons should be findable by IP
    hits = storage.search_events(src_ip=ATTACKER_IP, target_user=ADMIN_USER)
    assert len(hits) >= 1
