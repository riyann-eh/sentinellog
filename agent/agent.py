"""The agent loop: pull from a source, batch, and ship to the server."""

from __future__ import annotations

import platform
import socket
import time
from typing import Optional

from .sources import EventSource
from .transport import ServerTransport


class Agent:
    def __init__(self, transport: ServerTransport, source: EventSource,
                 batch_size: int = 50, flush_interval: float = 2.0):
        self.transport = transport
        self.source = source
        self.batch_size = batch_size
        self.flush_interval = flush_interval

    def run(self) -> None:
        self.transport.register()
        self.transport.flush_spool()

        batch: list[dict] = []
        last_flush = time.time()
        last_spool_retry = time.time()

        def flush():
            nonlocal batch, last_flush
            if batch:
                self.transport.send_batch(batch)
                batch = []
            last_flush = time.time()

        print("agent: streaming events (Ctrl+C to stop)")
        try:
            for rec in self.source.events():
                batch.append(rec)
                now = time.time()
                if len(batch) >= self.batch_size or (now - last_flush) >= self.flush_interval:
                    flush()
                # periodically retry the spool in case the server came back
                if now - last_spool_retry >= 10:
                    self.transport.flush_spool()
                    last_spool_retry = now
        except KeyboardInterrupt:
            print("\nagent: stopping")
        finally:
            flush()


def resolve_host(configured: Optional[str]) -> str:
    return configured or socket.gethostname()


def os_label() -> str:
    return f"{platform.system()} {platform.release()}"
