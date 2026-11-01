"""Print a quick summary of what's in the database. Handy during development.

    python -m tools.stats
"""

from __future__ import annotations

import argparse

from sentinel.config import load_config
from sentinel.storage import Storage


def main() -> None:
    parser = argparse.ArgumentParser(description="Summarize the SentinelLog database.")
    parser.add_argument("--db", default=None)
    args = parser.parse_args()

    cfg = load_config()
    storage = Storage(args.db or cfg.resolve_path("database.path"))
    conn = storage._conn

    print(f"Events:     {storage.count_events()}")
    dets = storage.recent_detections(limit=100000)
    print(f"Detections: {len(dets)}")
    incs = storage.list_incidents(limit=100000)
    print(f"Incidents:  {len(incs)}")

    print("\nDetections by rule:")
    rows = conn.execute(
        "SELECT rule_title, COUNT(*) n, MAX(severity) sev "
        "FROM detections GROUP BY rule_id ORDER BY n DESC"
    ).fetchall()
    for r in rows:
        print(f"  {r['n']:>4}  sev{r['sev']:>3}  {r['rule_title']}")

    if incs:
        print("\nIncidents:")
        for inc in incs:
            print(f"  [{inc.severity:>3}] {inc.status:<8} {inc.title}")
            print(f"        key={inc.group_key} host={inc.host} stages={inc.stages}")
            print(f"        mitre={inc.mitre}")

    storage.close()


if __name__ == "__main__":
    main()
