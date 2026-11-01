"""Agent entry point.

Examples:
    # Live Windows event log -> local server (run as Administrator)
    python -m agent --source windows

    # Replay a file through the agent -> server path (any OS, good for testing)
    python -m agent --source file --file data/sample_attack.jsonl

    # Follow a growing file (simulated live stream)
    python -m agent --source file --file data/live.jsonl --follow
"""

from __future__ import annotations

import argparse
import uuid

from sentinel.config import load_config

from .agent import Agent, os_label, resolve_host
from .sources import FileEventSource, WindowsEventSource
from .transport import ServerTransport


def main() -> None:
    parser = argparse.ArgumentParser(description="SentinelLog agent")
    parser.add_argument("--source", choices=["windows", "file"], default="windows")
    parser.add_argument("--file", help="JSONL file for --source file")
    parser.add_argument("--follow", action="store_true", help="tail the file")
    parser.add_argument("--server", help="override server URL")
    parser.add_argument("--agent-id", help="stable agent id (default: random)")
    args = parser.parse_args()

    cfg = load_config()
    server_url = args.server or cfg.get("agent.server_url", "http://127.0.0.1:8000")
    host = resolve_host(cfg.get("agent.host") or None)
    agent_id = args.agent_id or f"{host}-{uuid.getnode():x}"

    transport = ServerTransport(
        server_url=server_url,
        api_key=str(cfg.get("server.agent_api_key", "")),
        agent_id=agent_id,
        host=host,
        os_name=os_label(),
        spool_path=cfg.resolve_path("agent.spool_path", "data/agent_spool.jsonl"),
    )

    if args.source == "file":
        if not args.file:
            parser.error("--source file requires --file")
        source = FileEventSource(args.file, follow=args.follow)
    else:
        channels = cfg.get("agent.channels", ["Security"])
        source = WindowsEventSource(channels, host_fallback=host)

    agent = Agent(
        transport=transport,
        source=source,
        batch_size=int(cfg.get("agent.batch_size", 50)),
        flush_interval=float(cfg.get("agent.flush_interval", 2.0)),
    )
    print(f"agent: id={agent_id} host={host} server={server_url} source={args.source}")
    agent.run()


if __name__ == "__main__":
    main()
