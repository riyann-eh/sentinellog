"""Replay a JSONL event file through the pipeline as if events were live.

Reads the file produced by tools/generate_logs.py (or exported real events),
normalizes each record and feeds it through the full pipeline. Supports two
speeds:

  --speed realtime   honor the gaps between timestamps, scaled by --factor
  --speed asap       process everything as fast as possible (default)

Usage:
    python -m tools.replay --file data/sample_attack.jsonl
    python -m tools.replay --file data/sample_attack.jsonl --speed realtime --factor 60
"""

from __future__ import annotations

import argparse
import json
import time
from pathlib import Path

from sentinel.config import load_config
from sentinel.models import from_iso
from sentinel.pipeline import Pipeline
from sentinel.storage import Storage
from sentinel.winevents import normalize_windows_event


def load_records(path: Path) -> list[dict]:
    records: list[dict] = []
    with open(path, "r", encoding="utf-8") as fh:
        for line in fh:
            line = line.strip()
            if line:
                records.append(json.loads(line))
    records.sort(key=lambda r: r["timestamp"])
    return records


def build_pipeline(storage: Storage) -> Pipeline:
    """Assemble the pipeline from whatever processors are available.

    Detection/correlation/alerting are added here as those phases land. Imports
    are guarded so Phase 1 runs with storage only.
    """
    pipeline = Pipeline(storage)

    try:
        from sentinel.detection import DetectionProcessor  # type: ignore
        from sentinel.config import load_config as _lc
        cfg = _lc()
        pipeline.add(DetectionProcessor(cfg))
    except Exception:
        pass

    try:
        from sentinel.correlation import CorrelationProcessor  # type: ignore
        cfg = load_config()
        pipeline.add(CorrelationProcessor(cfg))
    except Exception:
        pass

    try:
        from sentinel.alerting import AlertProcessor  # type: ignore
        cfg = load_config()
        pipeline.add(AlertProcessor(cfg))
    except Exception as exc:
        print(f"replay: alerting disabled: {exc}")

    return pipeline


def main() -> None:
    parser = argparse.ArgumentParser(description="Replay a JSONL event file.")
    parser.add_argument("--file", required=True, help="Path to JSONL event file")
    parser.add_argument("--speed", choices=["asap", "realtime"], default="asap")
    parser.add_argument("--factor", type=float, default=60.0,
                        help="Realtime speed-up factor (60 = 1 min -> 1 sec)")
    parser.add_argument("--db", default=None, help="Override database path")
    args = parser.parse_args()

    cfg = load_config()
    db_path = args.db or cfg.resolve_path("database.path")
    storage = Storage(db_path)
    pipeline = build_pipeline(storage)

    records = load_records(Path(args.file))
    print(f"Replaying {len(records)} events from {args.file} "
          f"(speed={args.speed}) into {db_path}")

    prev_ts = None
    processed = 0
    for rec in records:
        ts = from_iso(rec["timestamp"])
        if args.speed == "realtime" and prev_ts is not None:
            gap = (ts - prev_ts).total_seconds() / max(args.factor, 0.001)
            if gap > 0:
                time.sleep(min(gap, 5.0))  # cap sleeps so demos never stall
        prev_ts = ts

        event = normalize_windows_event(
            event_id=int(rec["event_id"]),
            fields=rec.get("fields", {}),
            timestamp=ts,
            host=rec.get("host", "unknown"),
            raw=rec.get("raw"),
        )
        pipeline.process(event)
        processed += 1

    print(f"Done. Processed {processed} events. "
          f"Total events in DB: {storage.count_events()}")
    print(f"Detections: {len(storage.recent_detections(limit=10000))}  "
          f"Incidents: {len(storage.list_incidents(limit=10000))}")
    storage.close()


if __name__ == "__main__":
    main()
