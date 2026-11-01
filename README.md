# SentinelLog

A security log analysis and threat detection tool for Windows. It reads a
machine's security logs in real time, matches them against Sigma detection
rules, links related events into a single incident with a timeline and threat
score, and alerts an analyst (Telegram / email / console) with an optional
one-tap response that disables the account, kills the session and blocks the
attacker's IP.

Built around an **agent + server** design: a small agent runs on each monitored
machine and ships logs to a central server that detects, correlates, stores and
alerts. For the demo both run on one Windows VM; the same design scales to many
monitored hosts reporting to one server.

## Status

Under active development. Build phases:

- [x] Phase 0 - project setup
- [x] Phase 1 - foundation (event schema, storage, log generator, replay)
- [ ] Phase 2 - live log reader and agent
- [ ] Phase 3 - Sigma detection engine
- [ ] Phase 4 - correlation and incidents
- [ ] Phase 5 - alerting and response
- [ ] Phase 6 - dashboard and search
- [ ] Phase 7 - packaging and install
- [ ] Phase 8 - testing and hardening
- [ ] Phase 9 - live demo and report

## Quick start (development, no VM needed)

```powershell
# 1. Create and activate a virtual environment
python -m venv .venv
.\.venv\Scripts\Activate.ps1

# 2. Install dependencies
pip install -r requirements.txt

# 3. Generate a synthetic attack log
python -m tools.generate_logs --out data/sample_attack.jsonl

# 4. Replay it through the pipeline into the database
python -m tools.replay --file data/sample_attack.jsonl

# Realtime-ish replay (1 minute of log time per second), good for demos:
python -m tools.replay --file data/sample_attack.jsonl --speed realtime --factor 60
```

## Configuration

- `config/config.yaml` - main settings (committed).
- `config/secrets.yaml` - tokens and passwords (gitignored). Copy from
  `config/secrets.example.yaml`.

## Project layout

```
sentinel/     core library: config, models, storage, pipeline, winevents
agent/        Windows log reader + transport (Phase 2)
server/       API, detection, correlation, alerting, response (Phases 2-5)
dashboard/    Streamlit UI (Phase 6)
rules/        Sigma detection rules (Phase 3)
config/       configuration files
tools/        log generator, replay (Phase 1)
tests/        automated tests (Phase 8)
docs/         README assets, DEMO.md, report (Phase 7+)
```

## Safety

Run the attack demo only between machines you own, on an isolated host-only
network. Response actions are disabled by default (`response.enabled: false`)
and never touch accounts/IPs on the safe-list.
