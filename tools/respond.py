"""Manually trigger a response against an incident (contain the attack).

Used for testing and as the action behind the dashboard / Telegram Block button.

    python -m tools.respond --incident <incident_id>
    python -m tools.respond --latest          # respond to the newest incident
"""

from __future__ import annotations

import argparse

from sentinel.config import load_config
from sentinel.response import ResponseManager
from sentinel.storage import Storage


def main() -> None:
    parser = argparse.ArgumentParser(description="Contain an incident.")
    parser.add_argument("--incident", help="Incident ID to respond to")
    parser.add_argument("--latest", action="store_true", help="Respond to newest incident")
    parser.add_argument("--db", default=None)
    args = parser.parse_args()

    cfg = load_config()
    storage = Storage(args.db or cfg.resolve_path("database.path"))

    if args.latest:
        incidents = storage.list_incidents(limit=1)
        incident = incidents[0] if incidents else None
    elif args.incident:
        incident = storage.get_incident(args.incident)
    else:
        parser.error("provide --incident <id> or --latest")
        return

    if incident is None:
        print("No matching incident found.")
        return

    print(f"Responding to incident {incident.incident_id} "
          f"(severity {incident.severity}, status {incident.status})")
    mgr = ResponseManager(storage, cfg)
    if not mgr.enabled:
        print("NOTE: response.enabled is false -> actions will be SIMULATED only.")

    actions = mgr.respond_to_incident(incident)
    for a in actions:
        print(f"  [{a.status:>9}] {a.action:<16} target={a.target:<20} {a.detail}")

    print(f"Incident status is now: {incident.status}")
    storage.close()


if __name__ == "__main__":
    main()
