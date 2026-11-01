"""Phase 2 tests: agent file source, Windows XML parsing, spool buffering."""

from __future__ import annotations

import json

from agent.sources import FileEventSource, _parse_event_xml
from agent.transport import ServerTransport


SAMPLE_XML = """<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'>
  <System>
    <EventID>4625</EventID>
    <TimeCreated SystemTime='2026-11-01T17:00:00.000000Z'/>
    <Computer>WIN-VM</Computer>
  </System>
  <EventData>
    <Data Name='TargetUserName'>sysadmin</Data>
    <Data Name='IpAddress'>10.0.0.66</Data>
    <Data Name='LogonType'>10</Data>
  </EventData>
</Event>"""


def test_file_source_reads_records(tmp_path):
    p = tmp_path / "events.jsonl"
    recs = [
        {"event_id": 4625, "timestamp": "2026-11-01T17:00:00Z", "host": "WIN-VM", "fields": {}},
        {"event_id": 4624, "timestamp": "2026-11-01T17:00:05Z", "host": "WIN-VM", "fields": {}},
    ]
    p.write_text("\n".join(json.dumps(r) for r in recs), encoding="utf-8")

    out = list(FileEventSource(p).events())
    assert len(out) == 2
    assert out[0]["event_id"] == 4625


def test_parse_windows_event_xml():
    rec = _parse_event_xml(SAMPLE_XML, host_fallback="fallback")
    assert rec is not None
    assert rec["event_id"] == 4625
    assert rec["host"] == "WIN-VM"
    assert rec["fields"]["TargetUserName"] == "sysadmin"
    assert rec["fields"]["IpAddress"] == "10.0.0.66"
    assert rec["fields"]["EventID"] == 4625


def test_parse_bad_xml_returns_none():
    assert _parse_event_xml("not xml", "h") is None


def test_transport_spools_on_failure_then_flushes(tmp_path, monkeypatch):
    spool = tmp_path / "spool.jsonl"
    t = ServerTransport("http://localhost:9", "k", "agent1", "WIN-VM", "Windows", spool)

    recs = [{"event_id": 4625, "timestamp": "t", "host": "WIN-VM", "fields": {}}]

    # make the HTTP post fail -> batch should be spooled
    def boom(records):
        raise RuntimeError("server down")

    monkeypatch.setattr(t, "_post_ingest", boom)
    assert t.send_batch(recs) is False
    assert spool.exists()
    assert len(spool.read_text(encoding="utf-8").strip().splitlines()) == 1

    # server comes back -> flush_spool resends and clears the spool
    sent = {}

    def ok(records):
        sent["n"] = len(records)
        return True

    monkeypatch.setattr(t, "_post_ingest", ok)
    assert t.flush_spool() == 1
    assert sent["n"] == 1
    assert not spool.exists()
