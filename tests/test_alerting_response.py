"""Phase 5 tests: alert gating/escalation/formatting and response safety."""

from __future__ import annotations

from datetime import datetime, timezone

import pytest

from sentinel.alerting import AlertManager, format_incident, severity_band
from sentinel.config import Config
from sentinel.models import Incident
from sentinel.response import ResponseManager
from sentinel.storage import Storage


def _cfg(**overrides):
    data = {
        "alerting": {"channels": ["console"], "min_severity": 40, "dedup_seconds": 300},
        "response": {
            "enabled": False,
            "safe_list_users": ["Administrator"],
            "safe_list_ips": ["127.0.0.1"],
        },
    }
    data.update(overrides)
    return Config(data)


def _incident(severity=100, **kw):
    base = dict(
        group_key="ip:10.0.0.66",
        host="WIN-VM",
        severity=severity,
        identifiers=["ip:10.0.0.66", "user:sysadmin", "user:svc_update"],
        stages=["brute_force", "privilege_escalation"],
        mitre=["T1110", "T1098"],
        event_ids=["e1", "e2", "e3"],
        title="Brute force -> Privilege escalation on WIN-VM from 10.0.0.66",
        first_seen=datetime(2026, 1, 1, tzinfo=timezone.utc),
        last_seen=datetime(2026, 1, 1, tzinfo=timezone.utc),
    )
    base.update(kw)
    return Incident(**base)


class _CaptureChannel:
    name = "capture"

    def __init__(self):
        self.sent = []

    def send(self, incident, text):
        self.sent.append((incident.severity, text))
        return True


@pytest.fixture()
def storage(tmp_path):
    s = Storage(tmp_path / "ar.db")
    yield s
    s.close()


# -- alerting ------------------------------------------------------------

def test_severity_bands():
    assert severity_band(95) == "CRITICAL"
    assert severity_band(75) == "HIGH"
    assert severity_band(40) == "MEDIUM"
    assert severity_band(10) == "LOW"


def test_below_min_severity_does_not_alert():
    mgr = AlertManager(_cfg())
    cap = _CaptureChannel()
    mgr.channels = [cap]
    assert mgr.alert(_incident(severity=30)) is False
    assert cap.sent == []


def test_first_crossing_alerts_once():
    mgr = AlertManager(_cfg())
    cap = _CaptureChannel()
    mgr.channels = [cap]
    inc = _incident(severity=40)
    assert mgr.alert(inc) is True
    assert inc.alerted_severity == 40
    # same severity again -> suppressed
    assert mgr.alert(inc) is False
    assert len(cap.sent) == 1


def test_band_escalation_bypasses_dedup():
    mgr = AlertManager(_cfg())
    cap = _CaptureChannel()
    mgr.channels = [cap]
    inc = _incident(severity=40)
    mgr.alert(inc)                 # MEDIUM
    inc.severity = 100
    assert mgr.alert(inc) is True  # CRITICAL -> alerts despite dedup window
    assert [s for s, _ in cap.sent] == [40, 100]


def test_format_includes_key_facts():
    text = format_incident(_incident())
    assert "CRITICAL" in text
    assert "10.0.0.66" in text
    assert "sysadmin" in text
    assert "T1110" in text


# -- response ------------------------------------------------------------

def test_safe_list_blocks_action(storage):
    mgr = ResponseManager(storage, _cfg())
    a = mgr.disable_account("inc1", "WIN-VM", "Administrator")
    assert a.status == "skipped"
    a2 = mgr.block_ip("inc1", "WIN-VM", "127.0.0.1")
    assert a2.status == "skipped"


def test_invalid_target_rejected(storage):
    mgr = ResponseManager(storage, _cfg())
    a = mgr.block_ip("inc1", "WIN-VM", "not-an-ip; rm -rf /")
    assert a.status == "failed"
    a2 = mgr.disable_account("inc1", "WIN-VM", "bad user name!")
    assert a2.status == "failed"


def test_disabled_response_is_simulated(storage):
    mgr = ResponseManager(storage, _cfg())  # enabled False
    a = mgr.disable_account("inc1", "WIN-VM", "svc_update")
    assert a.status == "simulated"
    assert "net user svc_update /active:no" in a.detail


def test_respond_to_incident_contains_and_audits(storage):
    mgr = ResponseManager(storage, _cfg())
    inc = _incident()
    storage.upsert_incident(inc)
    actions = mgr.respond_to_incident(inc)

    kinds = {a.action for a in actions}
    assert kinds == {"block_ip", "disable_account", "kill_session"}
    # attacker IP got a block action
    assert any(a.action == "block_ip" and a.target == "10.0.0.66" for a in actions)
    # incident marked contained and actions persisted
    assert inc.status == "blocked"
    assert len(storage.actions_for_incident(inc.incident_id)) == len(actions)
