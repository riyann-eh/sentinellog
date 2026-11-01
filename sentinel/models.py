"""Core data models shared across the whole system.

The Event is the normalized record every log source is converted into. It keeps
a small set of normalized meta fields (used by storage, correlation and the UI)
plus a free-form `fields` dict that preserves the original log's native field
names. Sigma rules match against `fields`, so keeping Windows names like
`EventID`, `TargetUserName`, `IpAddress` intact is intentional.
"""

from __future__ import annotations

import json
import uuid
from dataclasses import dataclass, field, asdict
from datetime import datetime, timezone
from typing import Any, Optional


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


def new_id() -> str:
    return uuid.uuid4().hex


def to_iso(dt: datetime) -> str:
    """Serialize a datetime to ISO-8601 with timezone (UTC assumed if naive)."""
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc).isoformat()


def from_iso(value: str) -> datetime:
    dt = datetime.fromisoformat(value)
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt


@dataclass
class Event:
    """A single normalized log record."""

    # Normalized meta fields (always present, used by the core pipeline).
    timestamp: datetime                 # when the event happened (UTC)
    host: str                           # machine the event came from
    source: str                         # log channel, e.g. "Security", "Sysmon"
    event_type: str                     # coarse category, e.g. "auth", "process"

    # Native fields preserved from the source log (Sigma matches on these).
    fields: dict[str, Any] = field(default_factory=dict)

    # Convenience normalized values, extracted from `fields` where available.
    target_user: Optional[str] = None   # account the action targeted
    src_ip: Optional[str] = None        # remote/source IP if any
    outcome: Optional[str] = None       # "success" | "failure" | None

    raw: Optional[str] = None           # original raw log text, if available
    event_id: str = field(default_factory=new_id)
    received_at: datetime = field(default_factory=utcnow)

    def to_row(self) -> dict[str, Any]:
        """Flatten to a dict suitable for the SQLite events table."""
        return {
            "event_id": self.event_id,
            "timestamp": to_iso(self.timestamp),
            "received_at": to_iso(self.received_at),
            "host": self.host,
            "source": self.source,
            "event_type": self.event_type,
            "target_user": self.target_user,
            "src_ip": self.src_ip,
            "outcome": self.outcome,
            "fields_json": json.dumps(self.fields, default=str),
            "raw": self.raw,
        }

    @classmethod
    def from_row(cls, row: dict[str, Any]) -> "Event":
        return cls(
            event_id=row["event_id"],
            timestamp=from_iso(row["timestamp"]),
            received_at=from_iso(row["received_at"]),
            host=row["host"],
            source=row["source"],
            event_type=row["event_type"],
            target_user=row["target_user"],
            src_ip=row["src_ip"],
            outcome=row["outcome"],
            fields=json.loads(row["fields_json"]) if row["fields_json"] else {},
            raw=row["raw"],
        )

    def searchable_text(self) -> str:
        """Concatenated text used to populate the full-text search index."""
        parts = [
            self.host,
            self.source,
            self.event_type,
            self.target_user or "",
            self.src_ip or "",
            self.outcome or "",
            self.raw or "",
            " ".join(f"{k}={v}" for k, v in self.fields.items()),
        ]
        return " ".join(p for p in parts if p)


@dataclass
class Detection:
    """A single rule firing against a single event."""

    rule_id: str
    rule_title: str
    severity: int                       # 1-100
    event_id: str                       # the event that triggered it
    host: str
    timestamp: datetime                 # timestamp of the triggering event
    mitre: list[str] = field(default_factory=list)   # ATT&CK technique IDs
    description: str = ""
    detection_id: str = field(default_factory=new_id)
    created_at: datetime = field(default_factory=utcnow)

    def to_row(self) -> dict[str, Any]:
        return {
            "detection_id": self.detection_id,
            "rule_id": self.rule_id,
            "rule_title": self.rule_title,
            "severity": self.severity,
            "event_id": self.event_id,
            "host": self.host,
            "timestamp": to_iso(self.timestamp),
            "created_at": to_iso(self.created_at),
            "mitre_json": json.dumps(self.mitre),
            "description": self.description,
        }

    @classmethod
    def from_row(cls, row: dict[str, Any]) -> "Detection":
        return cls(
            detection_id=row["detection_id"],
            rule_id=row["rule_id"],
            rule_title=row["rule_title"],
            severity=row["severity"],
            event_id=row["event_id"],
            host=row["host"],
            timestamp=from_iso(row["timestamp"]),
            created_at=from_iso(row["created_at"]),
            mitre=json.loads(row["mitre_json"]) if row["mitre_json"] else [],
            description=row["description"],
        )


@dataclass
class Incident:
    """A group of related detections/events telling one attack story."""

    group_key: str                      # the shared value that links events
    host: str
    severity: int = 0                   # threat score, rises as stages match
    status: str = "open"                # open | blocked | closed
    title: str = ""
    first_seen: datetime = field(default_factory=utcnow)
    last_seen: datetime = field(default_factory=utcnow)
    detection_ids: list[str] = field(default_factory=list)
    event_ids: list[str] = field(default_factory=list)       # timeline members
    stages: list[str] = field(default_factory=list)   # named kill-chain stages
    identifiers: list[str] = field(default_factory=list)     # linked IPs/users
    mitre: list[str] = field(default_factory=list)
    alerted_severity: int = 0          # severity at last alert (for dedup/escalation)
    incident_id: str = field(default_factory=new_id)

    def to_row(self) -> dict[str, Any]:
        return {
            "incident_id": self.incident_id,
            "group_key": self.group_key,
            "host": self.host,
            "severity": self.severity,
            "status": self.status,
            "title": self.title,
            "first_seen": to_iso(self.first_seen),
            "last_seen": to_iso(self.last_seen),
            "detection_ids_json": json.dumps(self.detection_ids),
            "event_ids_json": json.dumps(self.event_ids),
            "stages_json": json.dumps(self.stages),
            "identifiers_json": json.dumps(self.identifiers),
            "mitre_json": json.dumps(self.mitre),
            "alerted_severity": self.alerted_severity,
        }

    @classmethod
    def from_row(cls, row: dict[str, Any]) -> "Incident":
        return cls(
            incident_id=row["incident_id"],
            group_key=row["group_key"],
            host=row["host"],
            severity=row["severity"],
            status=row["status"],
            title=row["title"],
            first_seen=from_iso(row["first_seen"]),
            last_seen=from_iso(row["last_seen"]),
            detection_ids=json.loads(row["detection_ids_json"]) if row["detection_ids_json"] else [],
            event_ids=json.loads(row["event_ids_json"]) if row["event_ids_json"] else [],
            stages=json.loads(row["stages_json"]) if row["stages_json"] else [],
            identifiers=json.loads(row["identifiers_json"]) if row["identifiers_json"] else [],
            mitre=json.loads(row["mitre_json"]) if row["mitre_json"] else [],
            alerted_severity=row["alerted_severity"] if "alerted_severity" in row.keys() else 0,
        )


@dataclass
class ResponseAction:
    """A response action taken (or simulated) against a host."""

    incident_id: str
    host: str
    action: str                         # disable_account | kill_session | block_ip
    target: str                         # the user or IP acted on
    status: str                         # requested | done | failed | simulated | skipped
    detail: str = ""
    action_id: str = field(default_factory=new_id)
    created_at: datetime = field(default_factory=utcnow)

    def to_row(self) -> dict[str, Any]:
        return {
            "action_id": self.action_id,
            "incident_id": self.incident_id,
            "host": self.host,
            "action": self.action,
            "target": self.target,
            "status": self.status,
            "detail": self.detail,
            "created_at": to_iso(self.created_at),
        }

    @classmethod
    def from_row(cls, row: dict[str, Any]) -> "ResponseAction":
        return cls(
            action_id=row["action_id"],
            incident_id=row["incident_id"],
            host=row["host"],
            action=row["action"],
            target=row["target"],
            status=row["status"],
            detail=row["detail"],
            created_at=from_iso(row["created_at"]),
        )
