"""Ships batches of events to the server, buffering to disk when it's down.

If the server is unreachable, events are appended to a spool file and retried
on the next flush, so nothing is lost across a server restart or a network
blip. The spool is a plain JSONL file.
"""

from __future__ import annotations

import json
import os
from pathlib import Path

import requests


class ServerTransport:
    def __init__(self, server_url: str, api_key: str, agent_id: str,
                 host: str, os_name: str, spool_path: str | Path):
        self.base = server_url.rstrip("/")
        self.headers = {"X-API-Key": api_key}
        self.agent_id = agent_id
        self.host = host
        self.os_name = os_name
        self.spool_path = Path(spool_path)
        self.spool_path.parent.mkdir(parents=True, exist_ok=True)

    def register(self) -> bool:
        try:
            r = requests.post(
                f"{self.base}/register",
                json={"agent_id": self.agent_id, "host": self.host, "os": self.os_name},
                headers=self.headers, timeout=10,
            )
            return r.status_code == 200
        except Exception as exc:
            print(f"agent: register failed: {exc}")
            return False

    def _post_ingest(self, records: list[dict]) -> bool:
        payload = {
            "agent_id": self.agent_id,
            "host": self.host,
            "os": self.os_name,
            "events": records,
        }
        r = requests.post(f"{self.base}/ingest", json=payload,
                          headers=self.headers, timeout=20)
        if r.status_code != 200:
            raise RuntimeError(f"ingest HTTP {r.status_code}: {r.text[:200]}")
        return True

    def send_batch(self, records: list[dict]) -> bool:
        """Send a batch. On failure, spool it for later and report False."""
        if not records:
            return True
        try:
            self._post_ingest(records)
            return True
        except Exception as exc:
            print(f"agent: send failed ({exc}); spooling {len(records)} events")
            self._spool(records)
            return False

    def _spool(self, records: list[dict]) -> None:
        with open(self.spool_path, "a", encoding="utf-8") as fh:
            for rec in records:
                fh.write(json.dumps(rec) + "\n")

    def flush_spool(self) -> int:
        """Try to resend everything in the spool. Returns count resent."""
        if not self.spool_path.exists() or self.spool_path.stat().st_size == 0:
            return 0
        with open(self.spool_path, "r", encoding="utf-8") as fh:
            records = [json.loads(l) for l in fh if l.strip()]
        if not records:
            return 0
        try:
            self._post_ingest(records)
        except Exception:
            return 0  # still down; leave the spool intact
        # success: clear the spool
        os.remove(self.spool_path)
        print(f"agent: resent {len(records)} spooled events")
        return len(records)
