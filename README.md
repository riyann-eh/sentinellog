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

- [x] Phase 0 - project setup
- [x] Phase 1 - foundation (event schema, storage, log generator, replay)
- [x] Phase 2 - live log reader and agent
- [x] Phase 3 - Sigma detection engine
- [x] Phase 4 - correlation and incidents
- [x] Phase 5 - alerting and response
- [x] Phase 6 - dashboard and search
- [x] Phase 7 - packaging and install
- [ ] Phase 8 - testing and hardening
- [ ] Phase 9 - live demo and report

## Quick start (development, no VM needed)

```powershell
# 1. Create a virtual environment and install dependencies
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt

# 2. Generate a synthetic attack log and replay it through the full pipeline
.\.venv\Scripts\python.exe -m tools.generate_logs --out data/sample_attack.jsonl
.\.venv\Scripts\python.exe -m tools.replay --file data/sample_attack.jsonl

# 3. See what was detected and correlated
.\.venv\Scripts\python.exe -m tools.stats
```

## Running the full system

Three parts: the **server** (pipeline + API), the **dashboard**, and an
**agent** on each monitored machine.

```powershell
# terminal 1 - server (detection/correlation/alerting + API on :8000)
.\scripts\run_server.ps1

# terminal 2 - dashboard (http://localhost:8501)
.\scripts\run_dashboard.ps1

# terminal 3 - agent. On Windows, read the live event log (run as Administrator):
.\.venv\Scripts\python.exe -m agent --source windows
# ...or feed a file through the same agent->server path (any OS, for testing):
.\.venv\Scripts\python.exe -m agent --source file --file data/sample_attack.jsonl
```

Or run the server + dashboard in containers:

```bash
docker compose up --build        # server :8000, dashboard :8501
```

### Offline demo (no Kali VM)

```powershell
.\scripts\run_server.ps1
.\scripts\run_dashboard.ps1
.\scripts\run_demo.ps1 -Reset    # replays the attack in real time; watch the dashboard
```

### Live Windows + Kali demo

See **[docs/DEMO.md](docs/DEMO.md)** for the full walkthrough (lab setup, the
exact Kali attack commands, the expected alert at each stage, and containment).

## Tests

```powershell
.\.venv\Scripts\python.exe -m pytest tests/ -q
```

## Configuration

- `config/config.yaml` - main settings (committed).
- `config/secrets.yaml` - tokens and passwords (gitignored). Copy from
  `config/secrets.example.yaml`.

## Project layout

```
sentinel/     core library: config, models, storage, pipeline, winevents,
              sigma (detection engine), detection, correlation, alerting, response
agent/        log reader (Windows live + file source), transport, agent loop
server/       FastAPI app, request schemas, Telegram button listener
dashboard/    Streamlit UI + API client
rules/        Sigma detection rules (windows/ + sigmahq/)
config/       configuration (config.yaml committed; secrets.yaml gitignored)
tools/        log generator, replay, stats, manual response
scripts/      Windows installer, Sysmon config, run_* and demo scripts
tests/        automated tests
docs/         DEMO.md and report assets
```

## How it works

```
 monitored host                         central server
 ┌───────────────┐   HTTPS/API   ┌──────────────────────────────────┐
 │ agent         │ ────────────► │ ingest → detection (Sigma)        │
 │ (reads logs,  │               │   → correlation (incident + score)│
 │  runs blocks) │ ◄──────────── │   → alerting (Telegram/console)   │
 └───────────────┘   block cmd   │ storage (SQLite+FTS) ◄── dashboard│
                                  └──────────────────────────────────┘
```

Events are normalized (native Windows field names preserved), matched against
Sigma rules, then correlated: related detections sharing a source IP or account
within a time window collapse into a single incident whose threat score rises as
more kill-chain stages (recon → brute force → access → escalation) are observed.

## Safety

Run the attack demo only between machines you own, on an isolated host-only
network. Response actions are disabled by default (`response.enabled: false`)
and never touch accounts/IPs on the safe-list.
