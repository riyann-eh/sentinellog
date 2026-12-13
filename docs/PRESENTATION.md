---
title: "SentinelLog: Real-Time Security Log Analysis and Threat Detection"
author: "[Your Name]"
date: "[Presentation Date]"
---

# SentinelLog
## Real-Time Security Log Analysis and Threat Detection System

**[Your Name]**  
**[Student ID]**  
**[Course Name]**  
**[Date]**

---

# The Problem

## Attacks Hide in Noise

- **Organizations generate 10,000+ security events per hour**
- Individual events look benign in isolation
- Attacks only become visible when events are correlated

### Real Scenario
*Weekend attack: port scan → brute force → privilege escalation → malware*

**Each event seems normal. Together, they're critical.**

---

# The Challenge

## Why Manual Analysis Fails

| Challenge | Impact |
|-----------|--------|
| **Volume** | Thousands of events per minute |
| **Fragmentation** | Scattered across multiple log sources |
| **Signal-to-Noise** | 99%+ of activity is benign |
| **Time Pressure** | Minutes matter in incident response |

### We Need Automation

---

# Solution: SentinelLog

## A Complete SIEM System

Five integrated capabilities:

1. **Multi-Source Ingestion** - Windows Event Logs, Sysmon, PowerShell
2. **Sigma Detection Engine** - Industry-standard rules + MITRE ATT&CK
3. **Intelligent Correlation** - Groups related events into incidents
4. **Actionable Alerting** - Telegram/Email with severity escalation
5. **Searchable Archive** - Full-text search + interactive dashboard

---

# Architecture

```
Monitored Hosts (Agents)
         │
         │ HTTP/JSON
         ▼
Central Server
  ├─ Detection (Sigma Rules)
  ├─ Correlation (Incident Grouping)
  ├─ Alerting (Multi-Channel)
  └─ Storage (SQLite + FTS)
         │
         ▼
Dashboard (Streamlit)
```

**Distributed Design:** One server can monitor many hosts

---

# How It Works

## Data Flow

1. **Agent** reads Windows Event Log in real-time
2. **Normalizes** events to common schema
3. **Sends** to central server via HTTP
4. **Detection** engine evaluates Sigma rules
5. **Correlation** groups related events by IP/user/host
6. **Alerting** escalates based on threat score
7. **Dashboard** displays incidents and timelines

**End-to-end latency: < 1 second**

---

# Detection: Sigma Rules

## Industry Standard Format

```yaml
title: Successful RDP Login
detection:
  selection:
    EventID: 4624
    LogonType: 10
  condition: selection
level: medium
tags:
  - attack.initial_access
  - attack.t1021.001  # MITRE ATT&CK
```

### Why Sigma?
- Community-driven (1000+ rules available)
- Vendor-neutral
- MITRE ATT&CK mapped

---

# Correlation: The Key Innovation

## Linking Scattered Events

**Problem:** Same attacker, different events

**Solution:** Identifier overlap

```
Event 1: Failed login from 203.0.113.45
Event 2: Failed login from 203.0.113.45  (joins by IP)
Event 3: Success login, user=jsmith     (joins by IP)
Event 4: Create account by jsmith       (joins by user)
Event 5: PowerShell by jsmith           (joins by user)
```

**Result:** One incident with 5 events, unified timeline

---

# Threat Scoring

## Attack Progression = Higher Severity

**Concept:** Score based on kill-chain stages reached

| Stage | Weight | Example |
|-------|--------|---------|
| Initial Access | 20 | RDP login |
| Persistence | 20 | Create account |
| Privilege Escalation | **30** | Add to Admins |
| Execution | 20 | PowerShell |

**Demo Attack Score:** 20 + 20 + 30 + 20 = **90/100 (CRITICAL)**

---

# Alerting: Right Message, Right Time

## Severity-Based Escalation

| Severity | Threshold | Action |
|----------|-----------|--------|
| LOW | 20 | Console log |
| MEDIUM | 40 | Console + Telegram |
| HIGH | 70 | Console + Telegram + Email |
| **CRITICAL** | **90** | **All channels + Block button** |

### Smart Features
- De-duplication (no alert spam)
- Configurable thresholds
- Telegram Block button (one-tap response)

---

# Automated Response

## Safe by Default

**Block Button Actions:**
1. Disable attacker's account
2. Kill active RDP session
3. Block source IP in firewall

### Safety Guardrails
✓ Simulate mode (default: actions logged, not executed)  
✓ Safe-list (Administrator, SYSTEM never blocked)  
✓ Validation (verify target exists)  
✓ Audit trail (every action logged)

---

# Dashboard: Analyst Interface

## Streamlit Web Application

**Six Pages:**

1. **Overview** - System health, incident count
2. **Incidents** - List with severity, timeline
3. **Events** - Searchable table with filters
4. **Hosts** - Monitored inventory
5. **Live Feed** - Real-time event stream
6. **Search** - Full-text search across all events

**Demo:** Let's see it in action →

---

# LIVE DEMO

## Scenario: Kali Linux Attack on Windows VM

**Attack Steps:**
1. Port scan (nmap)
2. Brute force RDP (hydra)
3. Successful login
4. Create backdoor account
5. Privilege escalation
6. PowerShell malware download

**Watch:** Dashboard fills in real-time, incident builds, alert fires

---

# Demo Results

## What You'll See

- **Live Feed:** Events streaming in
- **Incident Created:** All events grouped automatically
- **Severity Escalates:** 20 → 40 → 70 → 90
- **Alert Received:** Telegram notification with Block button
- **Timeline View:** Complete attack narrative

**Attack detected in < 3 seconds from completion**

---

# Evaluation: Accuracy

## Tested on 80 Scenarios (Synthetic)

| Metric | Result |
|--------|--------|
| **Detection Rate** | **100%** (40/40 attacks detected) |
| **False Alarms** | **0%** (0/40 benign scenarios) |
| **Precision** | **100%** |
| **F1 Score** | **1.00** |

### All 6 Attack Stages: 100% Detection

*Caveat: Synthetic logs. Real-world validation needed.*

---

# Technical Highlights

## Implementation

- **Language:** Python 3.11
- **Detection:** Sigma rules (pySigma)
- **Server:** FastAPI (async)
- **Database:** SQLite + FTS5 (full-text search)
- **Dashboard:** Streamlit
- **Tests:** 41 passing (pytest)

**Lines of Code:** ~5,000  
**Development Time:** [Your timeline]

---

# MITRE ATT&CK Coverage

## 9 Techniques Across 6 Tactics

| Tactic | Technique | Detection |
|--------|-----------|-----------|
| Initial Access | T1021.001 (RDP) | ✓ |
| Execution | T1059.001 (PowerShell) | ✓ |
| Persistence | T1136.001 (Create Account) | ✓ |
| Privilege Escalation | T1098 (Account Manipulation) | ✓ |
| Credential Access | T1003 (Credential Dumping) | ✓ |
| Discovery | T1046 (Network Scan) | ✓ |

**Community rules add 20+ more techniques**

---

# What Makes This Unique?

## Key Differentiators

1. **Complete Solution** - Not just detection, but correlation + response
2. **Industry Standards** - Sigma rules, MITRE ATT&CK mapping
3. **Safe Automation** - Response actions with multiple guardrails
4. **Scalable Design** - Agent-server split supports many hosts
5. **Analyst-Centric** - Dashboard designed for investigation workflow

**Plus:** Fully open source, extensible, documented

---

# Limitations & Honesty

## What We Know

**Strengths:**
✓ 100% detection on modeled attacks  
✓ Sub-second latency  
✓ Zero false alarms on modeled benign activity  

**Limitations:**
⚠ Tested primarily on synthetic logs  
⚠ Windows-only (no Linux/Mac agents)  
⚠ Single-server architecture (scaling limits)  
⚠ Sigma subset (~80% of community rules supported)  

**Next Step:** Validate on real datasets (Mordor, live red team)

---

# Future Enhancements

## Roadmap

### High Priority
- Real dataset validation (Mordor, ATT&CK evals)
- Linux agent (auth.log, auditd)
- Scalability (message queue, time-series DB)

### Medium Priority
- Machine learning (anomaly detection)
- Graph analytics (entity relationships)
- User management + RBAC

### Research Questions
- Can behavioral baselining reduce false alarms?
- Optimal correlation time windows?

---

# Security Considerations

## Defense in Depth

**Data Protection:**
- API token authentication
- HTTPS for production (TLS 1.3)
- Database access control

**Response Safety:**
- Simulate-by-default
- Safe-list enforcement
- Full audit trail
- Target validation

**Operational Security:**
- Deploy in isolated management VLAN
- Regular token rotation
- Meta-monitoring (monitor the monitor)

---

# Use Cases

## Where SentinelLog Fits

1. **Small-to-Medium Enterprises**
   - Cost-effective SIEM alternative
   - Easy deployment (Docker)

2. **SOC Training**
   - Educational tool for incident response
   - Safe environment for learning correlation

3. **Red Team / Purple Team**
   - Validate detection coverage
   - Test evasion techniques

4. **Research**
   - Baseline for correlation algorithms
   - Detection rule effectiveness studies

---

# Lessons Learned

## What This Project Taught Me

1. **Standards Matter**
   - Sigma format = instant access to community knowledge

2. **Correlation is Hard**
   - Simple identifier overlap works well
   - But edge cases (delayed attacks) remain challenging

3. **Safety Can't Be Afterthought**
   - Automated response risks outage if misconfigured
   - Multiple guardrails essential

4. **Real-World ≠ Lab**
   - Synthetic data builds confidence
   - Real validation is critical next step

---

# Repository Structure

```
security_log_analysis_project/
├── sentinel/       # Core library (detection, correlation)
├── agent/          # Log collection agent
├── server/         # Central API server (FastAPI)
├── dashboard/      # Analyst UI (Streamlit)
├── rules/          # Sigma rules
│   ├── windows/    # Project-specific
│   └── sigmahq/    # Community rules
├── tools/          # Utilities (generate, evaluate)
├── tests/          # 41 automated tests
├── scripts/        # Setup + demo scripts
└── docs/           # Full documentation
```

**GitHub:** [Your repository URL]

---

# Demonstration Options

## Two Paths Available

### Path A: Live Attack
- Kali Linux → Windows VM
- Real tools (nmap, hydra)
- **Time:** ~15 minutes

### Path B: Offline Replay
- Pre-generated attack logs
- Replay at 10x speed
- **Time:** ~5 minutes

**Choose based on available time / environment**

---

# Questions?

## Demo Readiness

✓ **Dashboard:** Running on http://localhost:8501  
✓ **Server:** Listening on http://localhost:8000  
✓ **Agent:** Collecting Windows Event Logs  
✓ **Detection Rules:** 27 rules loaded  
✓ **Telegram Bot:** Configured and tested  

### Ready to demonstrate:
- Live attack scenario
- Dashboard navigation
- Alert flow
- Response actions (simulate mode)

---

# Key Takeaways

## What You Should Remember

1. **Correlation Transforms Data into Intelligence**
   - Individual events are noise
   - Grouped timelines tell the story

2. **Standards Enable Collaboration**
   - Sigma rules shareable across tools
   - MITRE ATT&CK common language

3. **Automation Needs Guardrails**
   - Response actions must default safe
   - Trust but verify

4. **Real-World Validation is Essential**
   - Lab success ≠ production success
   - Continuous evaluation required

---

# Conclusion

## SentinelLog Delivers

**Problem:** Attacks hide in log noise  
**Solution:** Automated detection, intelligent correlation, actionable alerts

**Achievements:**
✓ Complete SIEM implementation  
✓ Industry-standard detection (Sigma)  
✓ 100% detection on test scenarios  
✓ Sub-second latency  
✓ Safe automated response  

**Impact:** Reduces "weekend attack" response time from hours to seconds

---

# Thank You

## Contact & Resources

**Student:** [Your Name]  
**Email:** [Your Email]  
**GitHub:** [Repository URL]

### Documentation
- Full Report: `docs/FINAL_REPORT_FOR_PROFESSOR.md`
- Demo Guide: `docs/DEMO.md`
- Security: `docs/SECURITY.md`

### Try It
```bash
git clone [repository]
docker-compose up
# Visit http://localhost:8501
```

**Questions?**

---

# Backup Slides

*(Additional technical details if needed)*

---

# Backup: Sigma Rule Evaluation Algorithm

```python
def evaluate_rule(event, rule):
    for selection_block in rule.selections:
        matched = True
        for field, condition in selection_block:
            value = event.get(field)
            
            if condition.modifier == "contains":
                matched = condition.value in value
            elif condition.modifier == "re":
                matched = re.match(condition.value, value)
            else:
                matched = value == condition.value
            
            if not matched:
                break
        
        if matched:
            return True, matched_fields
    
    return False, {}
```

---

# Backup: Correlation Algorithm

```python
def correlate_event(event, incidents, time_window):
    event_ids = extract_identifiers(event)
    
    for incident in incidents:
        if event.time - incident.last_seen > time_window:
            continue
        
        incident_ids = incident.get_all_identifiers()
        
        if event_ids ∩ incident_ids ≠ ∅:
            incident.add_event(event)
            return incident
    
    # No match: create new incident
    return Incident(event)
```

---

# Backup: Performance Benchmarks

| Operation | Latency | Throughput |
|-----------|---------|------------|
| Event ingestion | 12ms (p50) | 950 eps |
| Detection (15 rules) | 3ms (p50) | - |
| Correlation lookup | 1ms (p50) | - |
| FTS search (10K events) | 15ms | - |
| Dashboard load | 800ms | - |

**Test Environment:** i7-12700K, 32GB RAM, NVMe SSD

---

# Backup: Database Schema

```sql
-- Events
CREATE TABLE events (
    id INTEGER PRIMARY KEY,
    timestamp TEXT NOT NULL,
    host TEXT NOT NULL,
    source TEXT NOT NULL,
    user TEXT,
    source_ip TEXT,
    data TEXT  -- JSON
);

-- Full-Text Search
CREATE VIRTUAL TABLE events_fts 
USING fts5(content, content=events);

-- Incidents
CREATE TABLE incidents (
    id TEXT PRIMARY KEY,
    severity_score INTEGER,
    identifiers TEXT,  -- JSON
    first_seen TEXT,
    last_seen TEXT
);
```

---

# Backup: Configuration Example

```yaml
detection:
  rule_dirs:
    - rules/windows
    - rules/sigmahq

correlation:
  time_window: 300  # seconds

alerting:
  thresholds:
    MEDIUM: 40
    HIGH: 70
    CRITICAL: 90
  channels:
    - type: telegram
      bot_token: ${TELEGRAM_BOT_TOKEN}

response:
  simulate: true  # safe default
  safelist:
    users: [Administrator, SYSTEM]
```
