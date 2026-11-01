"""Correlation engine: turn scattered detections into one incident story.

It links events that share an identifier (source IP, target user, or acting
user) inside a time window into a single Incident, tracks which kill-chain
stages have occurred, and raises a threat score as the attack progresses.

Two detections that aren't individually alarming (a burst of failed logons,
then a successful RDP logon, then a new admin) become one high-severity
incident with an ordered timeline.

Design notes:
  - Events are expected in roughly timestamp order (the replay tool and live
    tailing both provide this). Windows use event timestamps, not wall clock,
    so replay behaves identically to live.
  - Brute force and port-scan are *aggregations* computed here (not single
    Sigma rules): we count failures per IP and distinct ports per IP.
  - Single-event detections map to stages via STAGE_MAP.
  - An incident keeps a growing set of identifiers; a new event joins it when
    any of its identifiers overlap and it falls within the window.
"""

from __future__ import annotations

from collections import defaultdict, deque
from dataclasses import dataclass
from datetime import timedelta
from typing import TYPE_CHECKING, Deque, Optional

from .models import Event, Incident, utcnow
from .storage import Storage

if TYPE_CHECKING:
    from .config import Config


# stage -> contribution to the incident threat score
STAGE_WEIGHTS = {
    "recon": 10,
    "brute_force": 30,
    "valid_access": 25,
    "execution": 20,
    "persistence": 20,
    "privilege_escalation": 35,
}

# human-friendly ordering for timelines / titles
STAGE_ORDER = ["recon", "brute_force", "valid_access", "execution",
               "persistence", "privilege_escalation"]

# single-event rule_id -> (stage, mitre-ish). Brute force / recon are aggregated.
STAGE_MAP = {
    "slog-win-4624-rdp-logon": "valid_access",
    "slog-win-4720-user-created": "persistence",
    "slog-win-4732-admin-group-add": "privilege_escalation",
    "slog-sigmahq-net-localgroup-add": "privilege_escalation",
    "slog-win-4104-ps-download-cradle": "execution",
}

STAGE_LABEL = {
    "recon": "Reconnaissance",
    "brute_force": "Brute force",
    "valid_access": "Valid account access",
    "execution": "Execution",
    "persistence": "Persistence",
    "privilege_escalation": "Privilege escalation",
}


@dataclass
class _Window:
    """Sliding counters keyed by source IP, pruned by event time."""
    failures: Deque = None            # deque[(ts, user)]
    ports: Deque = None               # deque[(ts, port)]

    def __post_init__(self):
        if self.failures is None:
            self.failures = deque()
        if self.ports is None:
            self.ports = deque()


class CorrelationEngine:
    def __init__(self, storage: Storage, cfg: "Config"):
        self.storage = storage
        self.window = timedelta(seconds=int(cfg.get("correlation.window_seconds", 900)))
        self.bf_threshold = int(cfg.get("correlation.brute_force_threshold", 10))
        self.recon_threshold = int(cfg.get("correlation.recon_port_threshold", 5))
        self.trigger_severity = int(cfg.get("correlation.trigger_severity", 50))

        # per-(host, ip) sliding windows for aggregation
        self._windows: dict[tuple[str, str], _Window] = defaultdict(_Window)
        # identifier -> incident_id, for fast linking of open incidents
        self._index: dict[str, str] = {}
        self._rebuild_index()

    # -- index management -------------------------------------------------

    def _rebuild_index(self) -> None:
        for inc in self.storage.list_open_incidents():
            for ident in inc.identifiers:
                self._index[ident] = inc.incident_id

    def _event_identifiers(self, event: Event) -> set[str]:
        idents: set[str] = set()
        if event.src_ip and event.src_ip not in ("-", "::1", ""):
            idents.add(f"ip:{event.src_ip}")
        if event.target_user:
            idents.add(f"user:{event.target_user}")
        actor = event.fields.get("SubjectUserName")
        if actor and isinstance(actor, str) and actor not in ("-", ""):
            idents.add(f"user:{actor}")
        return idents

    def _find_incident(self, identifiers: set[str], host: str, ts) -> Optional[Incident]:
        for ident in identifiers:
            inc_id = self._index.get(ident)
            if not inc_id:
                continue
            inc = self.storage.get_incident(inc_id)
            if inc and inc.status == "open" and inc.host == host:
                if ts - inc.last_seen <= self.window:
                    return inc
        return None

    # -- aggregation ------------------------------------------------------

    def _prune(self, dq: Deque, now) -> None:
        while dq and (now - dq[0][0]) > self.window:
            dq.popleft()

    def _check_aggregations(self, event: Event) -> list[str]:
        """Return stages newly implied by aggregate counters for this event."""
        stages: list[str] = []
        ip = event.src_ip
        if not ip or ip in ("-", ""):
            return stages
        win = self._windows[(event.host, ip)]
        eid = event.fields.get("EventID")

        if eid == 4625:  # failed logon
            win.failures.append((event.timestamp, event.target_user))
            self._prune(win.failures, event.timestamp)
            if len(win.failures) >= self.bf_threshold:
                stages.append("brute_force")

        if eid == 3:  # sysmon network connect (port probe)
            port = event.fields.get("DestinationPort")
            win.ports.append((event.timestamp, port))
            self._prune(win.ports, event.timestamp)
            distinct = {p for _, p in win.ports}
            if len(distinct) >= self.recon_threshold:
                stages.append("recon")

        return stages

    # -- main entry -------------------------------------------------------

    def process(self, event: Event) -> Optional[Incident]:
        detections = getattr(event, "_detections", []) or []

        stages: list[str] = list(self._check_aggregations(event))
        for det in detections:
            stage = STAGE_MAP.get(det.rule_id)
            if stage:
                stages.append(stage)

        if not stages:
            return None  # nothing correlatable about this event

        identifiers = self._event_identifiers(event)
        max_det_sev = max((d.severity for d in detections), default=0)
        agg_is_trigger = "brute_force" in stages or "recon" in stages
        can_open = agg_is_trigger or max_det_sev >= self.trigger_severity

        inc = self._find_incident(identifiers, event.host, event.timestamp)
        if inc is None:
            if not can_open:
                # low-severity stage (e.g. lone RDP logon) with no incident to
                # attach to: record nothing, avoid noise.
                return None
            inc = Incident(
                group_key=sorted(identifiers)[0] if identifiers else event.host,
                host=event.host,
                first_seen=event.timestamp,
                last_seen=event.timestamp,
            )

        # merge this event into the incident
        inc.identifiers = sorted(set(inc.identifiers) | identifiers)
        inc.event_ids = list(dict.fromkeys(inc.event_ids + [event.event_id]))
        inc.detection_ids = list(dict.fromkeys(
            inc.detection_ids + [d.detection_id for d in detections]
        ))
        inc.stages = [s for s in STAGE_ORDER if s in (set(inc.stages) | set(stages))]
        for d in detections:
            for m in d.mitre:
                if m not in inc.mitre:
                    inc.mitre.append(m)
        inc.last_seen = max(inc.last_seen, event.timestamp)
        inc.severity = min(100, sum(STAGE_WEIGHTS.get(s, 0) for s in inc.stages))
        inc.title = self._title(inc)

        self.storage.upsert_incident(inc)
        for ident in inc.identifiers:
            self._index[ident] = inc.incident_id

        setattr(event, "_incident", inc)
        return inc

    def _title(self, inc: Incident) -> str:
        present = [STAGE_LABEL[s] for s in STAGE_ORDER if s in inc.stages]
        ip = next((i[3:] for i in inc.identifiers if i.startswith("ip:")), None)
        chain = " \u2192 ".join(present) if present else "Suspicious activity"
        who = f" from {ip}" if ip else ""
        return f"{chain} on {inc.host}{who}"


class CorrelationProcessor:
    """Pipeline processor wrapping a CorrelationEngine.

    The engine needs storage, but the pipeline passes storage at call time. We
    lazily bind the engine to the storage instance on first call.
    """

    def __init__(self, cfg: "Config"):
        self.cfg = cfg
        self._engine: Optional[CorrelationEngine] = None

    def __call__(self, event: Event, storage: Storage) -> None:
        if self._engine is None:
            self._engine = CorrelationEngine(storage, self.cfg)
        self._engine.process(event)
