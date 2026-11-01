"""Event sources for the agent.

An EventSource yields raw Windows-style records (the same shape the generator
produces and the server's /ingest expects):

    {"event_id": int, "timestamp": iso..., "host": str, "fields": {...}, "raw": str?}

Two implementations:
  - FileEventSource: reads a JSONL file, optionally following it (tail -f style).
    Used for development and for the demo fallback, works on any OS.
  - WindowsEventSource: subscribes to live Windows event-log channels via
    pywin32 and parses each event's XML into named fields. Windows-only; imports
    of pywin32 are deferred so this module loads anywhere.
"""

from __future__ import annotations

import json
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Iterator, Protocol


class EventSource(Protocol):
    def events(self) -> Iterator[dict]: ...


class FileEventSource:
    """Yield records from a JSONL file.

    follow=False: read everything once and stop (good for tests/replay-style).
    follow=True:  read existing lines, then keep watching for appended lines.
    """

    def __init__(self, path: str | Path, follow: bool = False, poll: float = 0.5):
        self.path = Path(path)
        self.follow = follow
        self.poll = poll

    def events(self) -> Iterator[dict]:
        with open(self.path, "r", encoding="utf-8") as fh:
            for line in fh:
                line = line.strip()
                if line:
                    yield json.loads(line)
            if not self.follow:
                return
            # tail: keep reading appended lines
            while True:
                where = fh.tell()
                line = fh.readline()
                if not line:
                    time.sleep(self.poll)
                    fh.seek(where)
                else:
                    line = line.strip()
                    if line:
                        yield json.loads(line)


# Namespace used in Windows event XML.
_EVT_NS = "{http://schemas.microsoft.com/win/2004/08/events/event}"


def _parse_event_xml(xml_text: str, host_fallback: str) -> dict | None:
    """Parse a rendered Windows event XML string into a raw record dict."""
    import xml.etree.ElementTree as ET

    try:
        root = ET.fromstring(xml_text)
    except ET.ParseError:
        return None

    system = root.find(f"{_EVT_NS}System")
    if system is None:
        return None

    eid_el = system.find(f"{_EVT_NS}EventID")
    try:
        event_id = int((eid_el.text or "0").strip()) if eid_el is not None else 0
    except ValueError:
        event_id = 0

    time_el = system.find(f"{_EVT_NS}TimeCreated")
    ts = None
    if time_el is not None:
        ts = time_el.get("SystemTime")
    if not ts:
        ts = datetime.now(timezone.utc).isoformat()

    comp_el = system.find(f"{_EVT_NS}Computer")
    host = (comp_el.text if comp_el is not None and comp_el.text else host_fallback)

    fields: dict = {"EventID": event_id}
    event_data = root.find(f"{_EVT_NS}EventData")
    if event_data is not None:
        for data in event_data.findall(f"{_EVT_NS}Data"):
            name = data.get("Name")
            if name:
                fields[name] = data.text

    return {
        "event_id": event_id,
        "timestamp": ts,
        "host": host,
        "fields": fields,
        "raw": xml_text,
    }


class WindowsEventSource:
    """Subscribe to live Windows event-log channels (pywin32).

    Uses EvtSubscribe for future events on each channel, renders each event to
    XML, and parses it into named fields. Requires Administrator rights for the
    Security channel. Windows-only.
    """

    def __init__(self, channels: list[str], host_fallback: str):
        self.channels = channels
        self.host_fallback = host_fallback

    def events(self) -> Iterator[dict]:
        import queue
        import threading

        import win32event
        import win32evtlog

        out: "queue.Queue[dict]" = queue.Queue()
        stop = threading.Event()
        handles = []

        def pump(channel: str):
            signal = win32event.CreateEvent(None, 0, 0, None)
            try:
                sub = win32evtlog.EvtSubscribe(
                    channel,
                    win32evtlog.EvtSubscribeToFutureEvents,
                    SignalEvent=signal,
                )
            except Exception as exc:
                print(f"agent: cannot subscribe to '{channel}': {exc}")
                return
            handles.append(sub)
            while not stop.is_set():
                rc = win32event.WaitForSingleObject(signal, 1000)
                if rc != win32event.WAIT_OBJECT_0:
                    continue
                while True:
                    try:
                        evts = win32evtlog.EvtNext(sub, 20)
                    except Exception:
                        break
                    if not evts:
                        break
                    for evt in evts:
                        try:
                            xml_text = win32evtlog.EvtRender(
                                evt, win32evtlog.EvtRenderEventXml
                            )
                        except Exception:
                            continue
                        rec = _parse_event_xml(xml_text, self.host_fallback)
                        if rec:
                            out.put(rec)

        threads = [threading.Thread(target=pump, args=(c,), daemon=True)
                   for c in self.channels]
        for t in threads:
            t.start()

        try:
            while True:
                try:
                    yield out.get(timeout=1.0)
                except Exception:
                    continue
        finally:
            stop.set()
