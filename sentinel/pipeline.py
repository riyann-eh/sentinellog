"""Event processing pipeline.

An Event flows through an ordered list of processors. Each processor receives
the Event (and the shared Storage) and may have side effects: persist it, run
detection rules, update incidents, send alerts. Phase 1 ships only the storage
processor; later phases append detection, correlation and alerting processors
without changing callers.
"""

from __future__ import annotations

from typing import Callable, Protocol

from .models import Event
from .storage import Storage


class Processor(Protocol):
    def __call__(self, event: Event, storage: Storage) -> None: ...


class StorageProcessor:
    """Persist every event. Almost always the first processor."""

    def __call__(self, event: Event, storage: Storage) -> None:
        storage.add_event(event)


class Pipeline:
    def __init__(self, storage: Storage, processors: list[Processor] | None = None):
        self.storage = storage
        self.processors: list[Processor] = processors or [StorageProcessor()]

    def add(self, processor: Processor) -> "Pipeline":
        self.processors.append(processor)
        return self

    def process(self, event: Event) -> None:
        for proc in self.processors:
            proc(event, self.storage)

    def process_many(self, events) -> int:
        count = 0
        for ev in events:
            self.process(ev)
            count += 1
        return count


def build_default_pipeline(storage: Storage, cfg, with_alerting: bool = True) -> "Pipeline":
    """Assemble the full pipeline: storage -> detection -> correlation -> alert.

    Used by both the live server and the replay tool so they behave identically.
    Imports are local to avoid import-time cost when only the core is needed.
    """
    from .detection import DetectionProcessor
    from .correlation import CorrelationProcessor

    pipeline = Pipeline(storage)
    pipeline.add(DetectionProcessor(cfg))
    pipeline.add(CorrelationProcessor(cfg))
    if with_alerting:
        from .alerting import AlertProcessor
        pipeline.add(AlertProcessor(cfg))
    return pipeline
