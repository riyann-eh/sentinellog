# SentinelLog - project report

## 1. Problem

Security-relevant activity is scattered across many logs (authentication,
application, network). Individually the entries look harmless; an attack only
becomes visible when related entries are read together. The goal was a tool that
ingests logs from multiple sources, detects suspicious patterns, correlates
related entries into a single incident timeline, alerts an analyst with
configurable thresholds and channels, and keeps a searchable archive for
investigation.

The driving scenario: over a holiday weekend an attacker brute-forces a sys
admin's remote login, gets in, and immediately escalates privileges. The tool
should link those dozens of events into one incident, alert the on-call analyst,
and allow the account to be disabled and the session terminated within minutes.

## 2. What was built

SentinelLog, a Windows-focused log analysis and threat-detection tool with five
parts matching the required outcomes:

1. **Ingestion pipeline** - a per-host agent reads live Windows event-log
   channels (Security, Sysmon, PowerShell) and ships normalized events to a
   central server. A file source replays recorded or synthetic logs through the
   exact same path for development and demos.
2. **Detection engine** - a Sigma rule engine (industry-standard detection
   format). It runs the project's own rules plus community SigmaHQ rules, and
   tags each detection with its MITRE ATT&CK technique.
3. **Correlation** - related detections and events (shared source IP or account,
   within a time window) collapse into one incident with an ordered kill-chain
   timeline and a threat score that rises as the attack progresses.
4. **Alerting + response** - configurable thresholds and channels (console,
   Telegram, email), de-duplicated with band-based escalation. Telegram alerts
   carry a one-tap **Block** button that disables the account, kills the session,
   and blocks the attacker's IP (with a safe-list and simulate-by-default guard).
5. **Searchable archive** - every event is stored in SQLite with full-text
   search, surfaced through a Streamlit dashboard (overview, incidents with
   timelines, search, hosts, live feed).

### Architecture

```
 monitored host                         central server
 ┌───────────────┐   HTTP/API    ┌──────────────────────────────────┐
 │ agent         │ ────────────► │ ingest → detection (Sigma)        │
 │ reads logs,   │               │   → correlation (incident+score)  │
 │ runs blocks   │ ◄──────────── │   → alerting (Telegram/console)   │
 └───────────────┘   block cmd   │ storage (SQLite+FTS) ◄── dashboard│
                                  └──────────────────────────────────┘
```

The agent/server split is deliberate: one server can monitor many hosts, which
is how the design scales beyond the single-machine demo.

## 3. How it works (key design decisions)

- **One normalized event, native fields kept.** Each event carries normalized
  meta fields (time, host, source, type, user, IP, outcome) plus the original
  Windows field names (`EventID`, `TargetUserName`, `IpAddress`, ...). Keeping
  native names means Sigma rules written for Windows match directly.
- **Sigma subset, failing loudly.** The engine implements a defined subset
  (selections, `and/or/not`, `N of`, field modifiers like `contains`/`re`). Rules
  using unsupported constructs (e.g. count aggregations) are rejected at load
  time instead of silently mis-matching. Aggregations like "many failures" are
  handled by the correlation layer instead.
- **Correlation by identifier overlap.** An incident holds a growing set of
  identifiers (IPs, accounts). A new event joins it when any identifier overlaps
  within the time window. This is what links the IP-based brute force to the
  account-based privilege escalation that follows the successful login.
- **Threat score = sum of kill-chain stage weights**, capped at 100, so severity
  reflects how far the attack has progressed, not just the loudest single rule.
- **Safe by default.** Response actions are simulated unless explicitly enabled,
  never touch safe-listed accounts/IPs, validate targets, and are fully audited.

## 4. Detection coverage (demo scenario)

| Stage | Windows evidence | Rule / mechanism | MITRE |
|------|------------------|------------------|-------|
| Reconnaissance | Sysmon ID 3 to many ports | correlation port-count | - |
| Brute force | many 4625 from one IP | correlation failure-count | T1110 |
| Valid access | 4624 LogonType 10 | Sigma rule | T1021.001 |
| Persistence | 4720 new account | Sigma rule | T1136.001 |
| Privilege escalation | 4732 admin-group add; 4688 `net localgroup` | Sigma rules (incl. SigmaHQ-adapted) | T1098, T1078 |
| Execution | 4104 PowerShell download cradle | Sigma rule | T1059.001 |

All six stages collapse into a single incident that reaches a score of 100/100.

## 5. Evaluation

Accuracy was measured with `tools/evaluate.py`, which runs many independent
scenarios through the real detection and correlation engines and scores them
against ground truth.

Result over 40 attack runs and 40 benign runs (varied random seeds):

| Metric | Value |
|--------|-------|
| Detection rate (recall) | 100% |
| False-alarm rate | 0% |
| Precision | 100% |
| Average incident severity | 100/100 |
| Per-stage recovery | 100% for all six stages |

**Honest caveat:** these numbers are on *synthetic* logs produced by the
project's generator, so they measure internal consistency (do the rules and
correlation reliably catch the modelled attack without firing on modelled
background noise), not real-world accuracy. Real environments have messier logs
and more diverse benign activity; the realistic next step is evaluation against
public datasets and live Kali runs (see limitations).

Automated tests: 41 passing (`pytest`), covering the event store and FTS search,
the Sigma parser/matcher, correlation (including a benign-no-incident check), the
alerting gate and response safety rails, the agent (file source, Windows XML
parsing, spool buffering), and the server API end to end.

## 6. Live demonstration

Two paths, both documented in `docs/DEMO.md`:

- **Live Kali -> Windows VM:** nmap scan, hydra RDP brute force, RDP login, then
  account creation / admin-group add / PowerShell cradle on the victim.
  SentinelLog builds one incident, escalates alerts to the analyst's phone, and
  the Block button drops the attacker.
- **Offline fallback (`scripts/run_demo.ps1`):** replays a synthetic attack in
  real time so the dashboard fills in and alerts fire with no VM. Verified
  end-to-end: alerts escalate MEDIUM -> HIGH -> CRITICAL as the chain unfolds.

## 7. Limitations and future work

- **Synthetic evaluation only.** Validate against public datasets (e.g. EVTX
  attack samples) and recorded live Kali runs for credible real-world numbers.
- **Windows-centric.** The event model is general; a Linux agent
  (auth.log/auditd) would make the multi-source claim concrete.
- **Single-process server, SQLite.** Fine for one or a few hosts. Scaling to
  many hosts means a message queue (Redis/Kafka) and a log-scale store
  (OpenSearch/ClickHouse); the agent/server split already anticipates this.
- **No data retention yet.** Events accumulate indefinitely; add age-based
  pruning/compaction before production.
- **Plain HTTP by default.** Safe only on an isolated network; terminate TLS in
  front of the server for real deployments (see `docs/SECURITY.md`).
- **Sigma subset.** Common constructs are supported; base64/utf16 transforms and
  native count aggregations are not.

## 8. Repository map

```
sentinel/   core: config, models, storage(+FTS), pipeline, winevents,
            sigma, detection, correlation, alerting, response
agent/      log sources (Windows live + file), transport (spool), loop
server/     FastAPI app, schemas, Telegram block-button listener
dashboard/  Streamlit UI + API client
rules/      Sigma rules (windows/ + sigmahq/)
tools/      generate_logs, replay, stats, respond, evaluate
scripts/    install_windows.ps1, sysmon-config.xml, run_*.ps1
docs/       DEMO.md, SECURITY.md, REPORT.md
tests/      41 automated tests
```
