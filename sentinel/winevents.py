"""Windows event helpers shared by the generator and the live agent.

Defines the Windows Security / Sysmon event IDs this project understands and a
function that turns a raw Windows-style field dict into a normalized `Event`.
Keeping this in one place means synthetic events (generator) and real events
(agent) are normalized identically, so rules behave the same in both.
"""

from __future__ import annotations

from datetime import datetime
from typing import Any

from .models import Event

# Metadata for the Windows event IDs we care about.
# channel: the Windows log channel; type: our coarse event_type category.
EVENT_META: dict[int, dict[str, str]] = {
    4624: {"channel": "Security", "type": "auth", "desc": "Successful logon"},
    4625: {"channel": "Security", "type": "auth", "desc": "Failed logon"},
    4634: {"channel": "Security", "type": "auth", "desc": "Logoff"},
    4647: {"channel": "Security", "type": "auth", "desc": "User initiated logoff"},
    4648: {"channel": "Security", "type": "auth", "desc": "Logon using explicit credentials"},
    4672: {"channel": "Security", "type": "auth", "desc": "Special privileges assigned"},
    4720: {"channel": "Security", "type": "account", "desc": "User account created"},
    4722: {"channel": "Security", "type": "account", "desc": "User account enabled"},
    4724: {"channel": "Security", "type": "account", "desc": "Password reset attempt"},
    4728: {"channel": "Security", "type": "account", "desc": "Member added to global group"},
    4732: {"channel": "Security", "type": "account", "desc": "Member added to local group"},
    4688: {"channel": "Security", "type": "process", "desc": "Process created"},
    4104: {"channel": "Microsoft-Windows-PowerShell/Operational", "type": "powershell", "desc": "Script block logging"},
    1:    {"channel": "Sysmon", "type": "process", "desc": "Sysmon process create"},
    3:    {"channel": "Sysmon", "type": "network", "desc": "Sysmon network connect"},
}

# Logon type 10 = RemoteInteractive (RDP), 3 = Network (SMB), 2 = Interactive.
LOGON_TYPE_NAMES = {
    "2": "Interactive",
    "3": "Network",
    "10": "RemoteInteractive",
}


def _first(fields: dict[str, Any], *names: str) -> Any:
    for n in names:
        if n in fields and fields[n] not in (None, ""):
            return fields[n]
    return None


def normalize_windows_event(
    event_id: int,
    fields: dict[str, Any],
    timestamp: datetime,
    host: str,
    raw: str | None = None,
) -> Event:
    """Build a normalized Event from a Windows-style field dict.

    `fields` should use native Windows names (EventID, TargetUserName,
    IpAddress, SubjectUserName, LogonType, CommandLine, ...). Those names are
    preserved so Sigma rules match them directly.
    """
    meta = EVENT_META.get(event_id, {"channel": "Security", "type": "other", "desc": ""})

    # Ensure EventID is present in the native fields for rule matching.
    fields = dict(fields)
    fields.setdefault("EventID", event_id)

    target_user = _first(fields, "TargetUserName", "SubjectUserName", "User", "AccountName")
    src_ip = _first(fields, "IpAddress", "SourceIp", "DestinationIp", "WorkstationName")

    # Outcome heuristics by event id.
    outcome: str | None = None
    if event_id == 4625:
        outcome = "failure"
    elif event_id in (4624, 4648, 4672):
        outcome = "success"

    return Event(
        timestamp=timestamp,
        host=host,
        source=meta["channel"],
        event_type=meta["type"],
        fields=fields,
        target_user=target_user if isinstance(target_user, str) else None,
        src_ip=src_ip if isinstance(src_ip, str) else None,
        outcome=outcome,
        raw=raw,
    )
