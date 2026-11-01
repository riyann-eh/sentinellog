"""Phase 3 tests: Sigma parsing, matching, modifiers, conditions, rule loading."""

from __future__ import annotations

from datetime import datetime, timezone

import pytest

from sentinel.models import Event
from sentinel.sigma import (
    SigmaParseError,
    UnsupportedSigma,
    load_rule_dict,
    load_rules_from_dir,
    parse_condition,
)
from sentinel.detection import DetectionEngine
from sentinel.winevents import normalize_windows_event
from tools.generate_logs import build

RULES_DIR = "rules"


def _ev(event_id: int, **fields) -> Event:
    return normalize_windows_event(
        event_id=event_id,
        fields=fields,
        timestamp=datetime.now(timezone.utc),
        host="WIN-VM",
    )


def _rule(detection: dict, logsource: dict | None = None, level: str = "high"):
    return load_rule_dict(
        {
            "title": "t",
            "id": "test",
            "level": level,
            "logsource": logsource or {"product": "windows", "service": "security"},
            "detection": detection,
        }
    )


def test_simple_equality():
    rule = _rule({"selection": {"EventID": 4625}, "condition": "selection"})
    assert rule.matches(_ev(4625, TargetUserName="bob"))
    assert not rule.matches(_ev(4624, TargetUserName="bob"))


def test_list_value_is_or():
    rule = _rule({"selection": {"GroupName": ["Administrators", "Backup Operators"]},
                  "condition": "selection"})
    assert rule.matches(_ev(4732, GroupName="Administrators"))
    assert rule.matches(_ev(4732, GroupName="Backup Operators"))
    assert not rule.matches(_ev(4732, GroupName="Users"))


def test_contains_all_modifier():
    rule = _rule({"sel": {"CommandLine|contains|all": ["localgroup", "/add"]},
                  "condition": "sel"})
    assert rule.matches(_ev(4688, CommandLine="net localgroup Administrators x /add"))
    assert not rule.matches(_ev(4688, CommandLine="net localgroup Administrators"))


def test_endswith_modifier():
    rule = _rule({"sel": {"NewProcessName|endswith": [r"\net.exe", r"\net1.exe"]},
                  "condition": "sel"})
    assert rule.matches(_ev(4688, NewProcessName=r"C:\Windows\System32\net.exe"))
    assert not rule.matches(_ev(4688, NewProcessName=r"C:\Windows\System32\cmd.exe"))


def test_wildcard_plain_value():
    rule = _rule({"sel": {"CommandLine": "net user * /add"}, "condition": "sel"})
    assert rule.matches(_ev(4688, CommandLine="net user svc_update P@ss /add"))


def test_and_or_not_conditions():
    rule = _rule(
        {
            "a": {"EventID": 4624},
            "b": {"LogonType": 10},
            "filter": {"TargetUserName": "SYSTEM"},
            "condition": "a and b and not filter",
        }
    )
    assert rule.matches(_ev(4624, LogonType=10, TargetUserName="bob"))
    assert not rule.matches(_ev(4624, LogonType=10, TargetUserName="SYSTEM"))
    assert not rule.matches(_ev(4624, LogonType=3, TargetUserName="bob"))


def test_one_of_pattern():
    rule = _rule(
        {
            "sel_a": {"EventID": 4720},
            "sel_b": {"EventID": 4732},
            "condition": "1 of sel_*",
        }
    )
    assert rule.matches(_ev(4720))
    assert rule.matches(_ev(4732))
    assert not rule.matches(_ev(4624))


def test_condition_parser_rejects_garbage():
    with pytest.raises(SigmaParseError):
        parse_condition("selection and and")


def test_count_aggregation_is_unsupported():
    with pytest.raises(UnsupportedSigma):
        load_rule_dict(
            {
                "title": "t",
                "detection": {
                    "sel": {"EventID": 4625},
                    "condition": "sel | count() > 5",
                },
            }
        )


def test_logsource_prefilter():
    # a security rule should ignore a sysmon-sourced event
    rule = _rule({"selection": {"EventID": 3}, "condition": "selection"},
                 logsource={"product": "windows", "service": "security"})
    sysmon_ev = _ev(3, SourceIp="10.0.0.66")  # source becomes "Sysmon"
    assert not rule.matches(sysmon_ev)


def test_rules_dir_loads_and_detects_attack_chain():
    rules = load_rules_from_dir(RULES_DIR)
    assert len(rules) >= 5
    engine = DetectionEngine(rules)

    events = build(count_background=50, seed=5, attack_offset_min=5)
    fired: set[str] = set()
    for rec in events:
        ev = normalize_windows_event(
            event_id=int(rec["event_id"]),
            fields=rec["fields"],
            timestamp=datetime.fromisoformat(rec["timestamp"]),
            host=rec["host"],
        )
        for det in engine.evaluate(ev):
            fired.add(det.rule_title)

    # the high-severity attack stages must be detected
    assert "User Account Created" in fired
    assert "Member Added to Privileged Local Group" in fired
    assert "PowerShell Download Cradle" in fired
    # the SigmaHQ-adapted community rule must also fire
    assert "Net.EXE Privileged Group Modification" in fired


def test_mitre_extracted_from_tags():
    rule = load_rule_dict(
        {
            "title": "t",
            "detection": {"sel": {"EventID": 4625}, "condition": "sel"},
            "tags": ["attack.credential_access", "attack.t1110.001"],
        }
    )
    assert "T1110.001" in rule.mitre
