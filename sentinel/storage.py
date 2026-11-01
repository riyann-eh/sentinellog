"""SQLite storage layer with full-text search.

Holds events, detections, incidents, response actions and known hosts. Uses an
FTS5 virtual table for fast free-text event search, kept in sync via triggers.
The connection uses WAL mode so the dashboard can read while the server writes.
"""

from __future__ import annotations

import sqlite3
from contextlib import contextmanager
from datetime import datetime
from pathlib import Path
from typing import Any, Iterable, Iterator, Optional

from .models import (
    Detection,
    Event,
    Incident,
    ResponseAction,
    to_iso,
    utcnow,
)

SCHEMA = """
CREATE TABLE IF NOT EXISTS events (
    event_id    TEXT PRIMARY KEY,
    timestamp   TEXT NOT NULL,
    received_at TEXT NOT NULL,
    host        TEXT NOT NULL,
    source      TEXT NOT NULL,
    event_type  TEXT NOT NULL,
    target_user TEXT,
    src_ip      TEXT,
    outcome     TEXT,
    fields_json TEXT,
    raw         TEXT
);
CREATE INDEX IF NOT EXISTS idx_events_ts ON events(timestamp);
CREATE INDEX IF NOT EXISTS idx_events_host ON events(host);
CREATE INDEX IF NOT EXISTS idx_events_srcip ON events(src_ip);
CREATE INDEX IF NOT EXISTS idx_events_user ON events(target_user);

CREATE TABLE IF NOT EXISTS detections (
    detection_id TEXT PRIMARY KEY,
    rule_id      TEXT NOT NULL,
    rule_title   TEXT NOT NULL,
    severity     INTEGER NOT NULL,
    event_id     TEXT NOT NULL,
    host         TEXT NOT NULL,
    timestamp    TEXT NOT NULL,
    created_at   TEXT NOT NULL,
    mitre_json   TEXT,
    description  TEXT
);
CREATE INDEX IF NOT EXISTS idx_det_ts ON detections(timestamp);
CREATE INDEX IF NOT EXISTS idx_det_rule ON detections(rule_id);

CREATE TABLE IF NOT EXISTS incidents (
    incident_id        TEXT PRIMARY KEY,
    group_key          TEXT NOT NULL,
    host               TEXT NOT NULL,
    severity           INTEGER NOT NULL,
    status             TEXT NOT NULL,
    title              TEXT,
    first_seen         TEXT NOT NULL,
    last_seen          TEXT NOT NULL,
    detection_ids_json TEXT,
    event_ids_json     TEXT,
    stages_json        TEXT,
    identifiers_json   TEXT,
    mitre_json         TEXT,
    alerted_severity   INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS idx_inc_group ON incidents(group_key, status);
CREATE INDEX IF NOT EXISTS idx_inc_last ON incidents(last_seen);

CREATE TABLE IF NOT EXISTS actions (
    action_id   TEXT PRIMARY KEY,
    incident_id TEXT NOT NULL,
    host        TEXT NOT NULL,
    action      TEXT NOT NULL,
    target      TEXT NOT NULL,
    status      TEXT NOT NULL,
    detail      TEXT,
    created_at  TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS hosts (
    host       TEXT PRIMARY KEY,
    last_seen  TEXT NOT NULL,
    agent_id   TEXT,
    os         TEXT,
    event_count INTEGER NOT NULL DEFAULT 0
);

CREATE VIRTUAL TABLE IF NOT EXISTS events_fts USING fts5(
    event_id UNINDEXED,
    body,
    tokenize = 'porter'
);
"""


class Storage:
    def __init__(self, db_path: str | Path):
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._conn = sqlite3.connect(
            str(self.db_path), check_same_thread=False, timeout=30.0
        )
        self._conn.row_factory = sqlite3.Row
        self._conn.execute("PRAGMA journal_mode=WAL;")
        self._conn.execute("PRAGMA foreign_keys=ON;")
        self._init_schema()

    def _init_schema(self) -> None:
        with self._conn:
            self._conn.executescript(SCHEMA)

    def close(self) -> None:
        self._conn.close()

    @contextmanager
    def _tx(self) -> Iterator[sqlite3.Connection]:
        with self._conn:
            yield self._conn

    # ---- events ---------------------------------------------------------

    def add_event(self, event: Event) -> None:
        row = event.to_row()
        with self._tx() as conn:
            conn.execute(
                """INSERT OR REPLACE INTO events
                   (event_id, timestamp, received_at, host, source, event_type,
                    target_user, src_ip, outcome, fields_json, raw)
                   VALUES (:event_id, :timestamp, :received_at, :host, :source,
                           :event_type, :target_user, :src_ip, :outcome,
                           :fields_json, :raw)""",
                row,
            )
            conn.execute(
                "INSERT INTO events_fts (event_id, body) VALUES (?, ?)",
                (event.event_id, event.searchable_text()),
            )
            self._touch_host(conn, event.host, event.received_at)

    def add_events(self, events: Iterable[Event]) -> int:
        count = 0
        for ev in events:
            self.add_event(ev)
            count += 1
        return count

    def get_event(self, event_id: str) -> Optional[Event]:
        cur = self._conn.execute(
            "SELECT * FROM events WHERE event_id = ?", (event_id,)
        )
        row = cur.fetchone()
        return Event.from_row(dict(row)) if row else None

    def recent_events(self, limit: int = 100, host: str | None = None) -> list[Event]:
        if host:
            cur = self._conn.execute(
                "SELECT * FROM events WHERE host = ? ORDER BY timestamp DESC LIMIT ?",
                (host, limit),
            )
        else:
            cur = self._conn.execute(
                "SELECT * FROM events ORDER BY timestamp DESC LIMIT ?", (limit,)
            )
        return [Event.from_row(dict(r)) for r in cur.fetchall()]

    def search_events(
        self,
        text: str | None = None,
        host: str | None = None,
        src_ip: str | None = None,
        target_user: str | None = None,
        event_type: str | None = None,
        start: datetime | None = None,
        end: datetime | None = None,
        limit: int = 200,
    ) -> list[Event]:
        """Search events with optional full-text term plus structured filters."""
        clauses: list[str] = []
        params: list[Any] = []
        base = "SELECT e.* FROM events e"

        if text:
            base += " JOIN events_fts f ON f.event_id = e.event_id"
            clauses.append("events_fts MATCH ?")
            params.append(text)

        if host:
            clauses.append("e.host = ?")
            params.append(host)
        if src_ip:
            clauses.append("e.src_ip = ?")
            params.append(src_ip)
        if target_user:
            clauses.append("e.target_user = ?")
            params.append(target_user)
        if event_type:
            clauses.append("e.event_type = ?")
            params.append(event_type)
        if start:
            clauses.append("e.timestamp >= ?")
            params.append(to_iso(start))
        if end:
            clauses.append("e.timestamp <= ?")
            params.append(to_iso(end))

        sql = base
        if clauses:
            sql += " WHERE " + " AND ".join(clauses)
        sql += " ORDER BY e.timestamp DESC LIMIT ?"
        params.append(limit)

        cur = self._conn.execute(sql, params)
        return [Event.from_row(dict(r)) for r in cur.fetchall()]

    def count_events(self) -> int:
        return self._conn.execute("SELECT COUNT(*) AS c FROM events").fetchone()["c"]

    # ---- detections -----------------------------------------------------

    def add_detection(self, det: Detection) -> None:
        with self._tx() as conn:
            conn.execute(
                """INSERT OR REPLACE INTO detections
                   (detection_id, rule_id, rule_title, severity, event_id, host,
                    timestamp, created_at, mitre_json, description)
                   VALUES (:detection_id, :rule_id, :rule_title, :severity,
                           :event_id, :host, :timestamp, :created_at,
                           :mitre_json, :description)""",
                det.to_row(),
            )

    def recent_detections(self, limit: int = 100) -> list[Detection]:
        cur = self._conn.execute(
            "SELECT * FROM detections ORDER BY timestamp DESC LIMIT ?", (limit,)
        )
        return [Detection.from_row(dict(r)) for r in cur.fetchall()]

    def get_detections(self, detection_ids: list[str]) -> list[Detection]:
        if not detection_ids:
            return []
        placeholders = ",".join("?" for _ in detection_ids)
        cur = self._conn.execute(
            f"SELECT * FROM detections WHERE detection_id IN ({placeholders})",
            detection_ids,
        )
        return [Detection.from_row(dict(r)) for r in cur.fetchall()]

    # ---- incidents ------------------------------------------------------

    def upsert_incident(self, inc: Incident) -> None:
        with self._tx() as conn:
            conn.execute(
                """INSERT OR REPLACE INTO incidents
                   (incident_id, group_key, host, severity, status, title,
                    first_seen, last_seen, detection_ids_json, event_ids_json,
                    stages_json, identifiers_json, mitre_json, alerted_severity)
                   VALUES (:incident_id, :group_key, :host, :severity, :status,
                           :title, :first_seen, :last_seen, :detection_ids_json,
                           :event_ids_json, :stages_json, :identifiers_json,
                           :mitre_json, :alerted_severity)""",
                inc.to_row(),
            )

    def get_incident(self, incident_id: str) -> Optional[Incident]:
        cur = self._conn.execute(
            "SELECT * FROM incidents WHERE incident_id = ?", (incident_id,)
        )
        row = cur.fetchone()
        return Incident.from_row(dict(row)) if row else None

    def find_open_incident(self, group_key: str, host: str) -> Optional[Incident]:
        cur = self._conn.execute(
            """SELECT * FROM incidents
               WHERE group_key = ? AND host = ? AND status = 'open'
               ORDER BY last_seen DESC LIMIT 1""",
            (group_key, host),
        )
        row = cur.fetchone()
        return Incident.from_row(dict(row)) if row else None

    def list_open_incidents(self, host: str | None = None) -> list[Incident]:
        if host:
            cur = self._conn.execute(
                "SELECT * FROM incidents WHERE status = 'open' AND host = ?", (host,)
            )
        else:
            cur = self._conn.execute("SELECT * FROM incidents WHERE status = 'open'")
        return [Incident.from_row(dict(r)) for r in cur.fetchall()]

    def list_incidents(self, limit: int = 100, status: str | None = None) -> list[Incident]:
        if status:
            cur = self._conn.execute(
                "SELECT * FROM incidents WHERE status = ? ORDER BY last_seen DESC LIMIT ?",
                (status, limit),
            )
        else:
            cur = self._conn.execute(
                "SELECT * FROM incidents ORDER BY last_seen DESC LIMIT ?", (limit,)
            )
        return [Incident.from_row(dict(r)) for r in cur.fetchall()]

    # ---- actions --------------------------------------------------------

    def add_action(self, action: ResponseAction) -> None:
        with self._tx() as conn:
            conn.execute(
                """INSERT OR REPLACE INTO actions
                   (action_id, incident_id, host, action, target, status, detail,
                    created_at)
                   VALUES (:action_id, :incident_id, :host, :action, :target,
                           :status, :detail, :created_at)""",
                action.to_row(),
            )

    def actions_for_incident(self, incident_id: str) -> list[ResponseAction]:
        cur = self._conn.execute(
            "SELECT * FROM actions WHERE incident_id = ? ORDER BY created_at",
            (incident_id,),
        )
        return [ResponseAction.from_row(dict(r)) for r in cur.fetchall()]

    # ---- hosts ----------------------------------------------------------

    def _touch_host(self, conn: sqlite3.Connection, host: str, when: datetime) -> None:
        conn.execute(
            """INSERT INTO hosts (host, last_seen, event_count)
               VALUES (?, ?, 1)
               ON CONFLICT(host) DO UPDATE SET
                 last_seen = excluded.last_seen,
                 event_count = event_count + 1""",
            (host, to_iso(when)),
        )

    def register_host(self, host: str, agent_id: str | None, os_name: str | None) -> None:
        with self._tx() as conn:
            conn.execute(
                """INSERT INTO hosts (host, last_seen, agent_id, os, event_count)
                   VALUES (?, ?, ?, ?, 0)
                   ON CONFLICT(host) DO UPDATE SET
                     last_seen = excluded.last_seen,
                     agent_id = COALESCE(excluded.agent_id, hosts.agent_id),
                     os = COALESCE(excluded.os, hosts.os)""",
                (host, to_iso(utcnow()), agent_id, os_name),
            )

    def list_hosts(self) -> list[dict[str, Any]]:
        cur = self._conn.execute("SELECT * FROM hosts ORDER BY last_seen DESC")
        return [dict(r) for r in cur.fetchall()]
