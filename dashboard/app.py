"""SentinelLog dashboard (Streamlit).

Run from the project root:

    streamlit run dashboard/app.py

It talks to the server's HTTP API only, so it works against a local server
(single-machine demo) or a remote central server (multi-machine) by changing
the server URL in the sidebar.

Pages:
  Overview     - health, severity mix, newest incidents, event-type chart
  Incidents    - incident list + full detail (timeline, MITRE, Block/Dismiss)
  Search       - full-text + structured search over the archive
  Hosts        - monitored machines with online/offline status
  Live events  - auto-refreshing recent-event feed
"""

from __future__ import annotations

import os
import sys
from datetime import datetime, timezone
from pathlib import Path

# Make the project root importable when launched via `streamlit run`.
ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import pandas as pd
import streamlit as st

from dashboard.api import ApiClient
from sentinel.config import load_config

st.set_page_config(page_title="SentinelLog", page_icon="🛡", layout="wide")

_cfg = load_config()
DEFAULT_URL = os.environ.get("SENTINEL_SERVER_URL") or _cfg.get("dashboard.server_url", "http://127.0.0.1:8000")
DEFAULT_KEY = os.environ.get("SENTINEL_API_KEY") or str(_cfg.get("server.agent_api_key", ""))
REFRESH = int(_cfg.get("dashboard.refresh_seconds", 5))
DASH_PASSWORD = os.environ.get("SENTINEL_DASH_PASSWORD") or str(_cfg.get("dashboard.password", "") or "")


def require_login() -> None:
    """Optional password gate. No-op when no password is configured."""
    if not DASH_PASSWORD:
        return
    if st.session_state.get("authed"):
        return
    st.title("🛡 SentinelLog")
    pw = st.text_input("Password", type="password")
    if st.button("Sign in"):
        if pw == DASH_PASSWORD:
            st.session_state["authed"] = True
            st.rerun()
        else:
            st.error("Incorrect password.")
    st.stop()


require_login()

SEVERITY_COLORS = {"CRITICAL": "#b00020", "HIGH": "#e65100", "MEDIUM": "#f9a825", "LOW": "#2e7d32"}


def band(sev: int) -> str:
    if sev >= 90:
        return "CRITICAL"
    if sev >= 70:
        return "HIGH"
    if sev >= 40:
        return "MEDIUM"
    return "LOW"


def sev_badge(sev: int) -> str:
    b = band(sev)
    return f"<span style='background:{SEVERITY_COLORS[b]};color:white;padding:2px 8px;border-radius:4px;font-weight:600'>{b} {sev}</span>"


def fmt_ts(iso: str) -> str:
    try:
        return datetime.fromisoformat(iso).strftime("%Y-%m-%d %H:%M:%S")
    except Exception:
        return iso


# -- sidebar / connection ------------------------------------------------

st.sidebar.title("🛡 SentinelLog")
server_url = st.sidebar.text_input("Server URL", value=DEFAULT_URL)
api_key = st.sidebar.text_input("API key", value=DEFAULT_KEY, type="password")
client = ApiClient(server_url, api_key)

try:
    health = client.health()
    st.sidebar.success(
        f"Connected\n\nEvents: {health['events']}\n\n"
        f"Incidents: {health['incidents']}\n\nHosts: {health['hosts']}"
    )
    resp_mode = "LIVE" if health.get("response_enabled") else "SIMULATED"
    st.sidebar.caption(f"Response mode: **{resp_mode}**")
    connected = True
except Exception as exc:
    st.sidebar.error(f"Cannot reach server:\n{exc}")
    connected = False

page = st.sidebar.radio("View", ["Overview", "Incidents", "Search", "Hosts", "Live events"])

if not connected:
    st.title("SentinelLog")
    st.warning("Not connected to a server. Start it with:\n\n"
               "`python -m uvicorn server.app:app --host 127.0.0.1 --port 8000`\n\n"
               "then set the correct Server URL in the sidebar.")
    st.stop()


# -- Overview ------------------------------------------------------------

def page_overview():
    st.title("Overview")

    @st.fragment(run_every=f"{REFRESH}s")
    def live_metrics():
        h = client.health()
        incidents = client.incidents(limit=500)
        c1, c2, c3, c4 = st.columns(4)
        c1.metric("Events", h["events"])
        c2.metric("Incidents", h["incidents"])
        open_count = sum(1 for i in incidents if i["status"] == "open")
        c3.metric("Open incidents", open_count)
        crit = sum(1 for i in incidents if i["severity"] >= 90)
        c4.metric("Critical", crit)

        if incidents:
            df = pd.DataFrame(incidents)
            df["band"] = df["severity"].apply(band)
            st.subheader("Incidents by severity")
            st.bar_chart(df["band"].value_counts())

            st.subheader("Newest incidents")
            for inc in incidents[:8]:
                st.markdown(
                    f"{sev_badge(inc['severity'])} &nbsp; **{inc['title']}** "
                    f"<br><small>{inc['status']} &middot; {fmt_ts(inc['last_seen'])} "
                    f"&middot; {inc['event_count']} events</small>",
                    unsafe_allow_html=True,
                )
        else:
            st.info("No incidents yet. Replay the sample attack or run the agent.")

        events = client.events(limit=500)
        if events:
            edf = pd.DataFrame(events)
            st.subheader("Events by type")
            st.bar_chart(edf["event_type"].value_counts())

    live_metrics()


# -- Incidents -----------------------------------------------------------

def page_incidents():
    st.title("Incidents")
    status_filter = st.selectbox("Status", ["all", "open", "blocked", "closed"])
    incidents = client.incidents(status=None if status_filter == "all" else status_filter, limit=200)

    if not incidents:
        st.info("No incidents match.")
        return

    table = pd.DataFrame([{
        "severity": i["severity"],
        "band": band(i["severity"]),
        "status": i["status"],
        "title": i["title"],
        "host": i["host"],
        "last_seen": fmt_ts(i["last_seen"]),
        "events": i["event_count"],
        "id": i["incident_id"],
    } for i in incidents])
    st.dataframe(table.drop(columns=["id"]), width="stretch", hide_index=True)

    labels = {f"[{i['severity']}] {i['title'][:70]}": i["incident_id"] for i in incidents}
    choice = st.selectbox("Open incident", list(labels.keys()))
    if choice:
        render_incident_detail(labels[choice])


def render_incident_detail(incident_id: str):
    detail = client.incident(incident_id)
    inc = detail["incident"]

    st.markdown("---")
    st.markdown(f"### {inc['title']}")
    st.markdown(sev_badge(inc["severity"]) + f" &nbsp; status: **{inc['status']}**",
                unsafe_allow_html=True)

    c1, c2, c3 = st.columns(3)
    c1.write(f"**Host:** {inc['host']}")
    c2.write(f"**First seen:** {fmt_ts(inc['first_seen'])}")
    c3.write(f"**Last seen:** {fmt_ts(inc['last_seen'])}")

    st.write("**Attack chain:** " + "  ->  ".join(inc["stages"]))
    st.write("**Identifiers:** " + ", ".join(inc["identifiers"]))
    if inc["mitre"]:
        st.write("**MITRE ATT&CK:** " + ", ".join(inc["mitre"]))

    # response controls
    rc1, rc2, _ = st.columns([1, 1, 4])
    if rc1.button("Block attacker", type="primary", key=f"block-{incident_id}"):
        res = client.respond(incident_id)
        st.success(f"Response triggered. Incident now: {res['status']}")
        st.json(res["actions"])
    if rc2.button("Refresh", key=f"refresh-{incident_id}"):
        st.rerun()

    st.subheader("Timeline")
    timeline = detail["timeline"]
    if timeline:
        tdf = pd.DataFrame([{
            "time": fmt_ts(e["timestamp"]),
            "type": e["event_type"],
            "source": e["source"],
            "EventID": e["fields"].get("EventID"),
            "user": e["target_user"],
            "src_ip": e["src_ip"],
            "detail": e["fields"].get("CommandLine") or e["fields"].get("ScriptBlockText") or "",
        } for e in timeline])
        st.dataframe(tdf, width='stretch', hide_index=True)

    st.subheader("Detections")
    dets = detail["detections"]
    if dets:
        ddf = pd.DataFrame([{
            "severity": d["severity"],
            "rule": d["rule_title"],
            "mitre": ", ".join(d["mitre"]),
            "time": fmt_ts(d["timestamp"]),
        } for d in dets])
        st.dataframe(ddf, width='stretch', hide_index=True)

    actions = detail["actions"]
    if actions:
        st.subheader("Response actions")
        adf = pd.DataFrame([{
            "action": a["action"],
            "target": a["target"],
            "status": a["status"],
            "detail": a["detail"],
            "time": fmt_ts(a["created_at"]),
        } for a in actions])
        st.dataframe(adf, width='stretch', hide_index=True)


# -- Search --------------------------------------------------------------

def page_search():
    st.title("Search the archive")
    c1, c2, c3 = st.columns(3)
    q = c1.text_input("Full-text")
    src_ip = c2.text_input("Source IP")
    target_user = c3.text_input("User")
    c4, c5, c6 = st.columns(3)
    host = c4.text_input("Host")
    event_type = c5.text_input("Event type")
    limit = c6.number_input("Limit", min_value=10, max_value=2000, value=200, step=10)

    if st.button("Search", type="primary"):
        hits = client.search(q=q, src_ip=src_ip, target_user=target_user,
                             host=host, event_type=event_type, limit=int(limit))
        st.caption(f"{len(hits)} result(s)")
        if hits:
            df = pd.DataFrame([{
                "time": fmt_ts(e["timestamp"]),
                "host": e["host"],
                "type": e["event_type"],
                "EventID": e["fields"].get("EventID"),
                "user": e["target_user"],
                "src_ip": e["src_ip"],
                "outcome": e["outcome"],
            } for e in hits])
            st.dataframe(df, width='stretch', hide_index=True)


# -- Hosts ---------------------------------------------------------------

def page_hosts():
    st.title("Monitored hosts")
    hosts = client.hosts()
    if not hosts:
        st.info("No hosts have reported yet.")
        return
    now = datetime.now(timezone.utc)
    rows = []
    for h in hosts:
        try:
            last = datetime.fromisoformat(h["last_seen"])
            online = (now - last).total_seconds() < 60
        except Exception:
            online = False
        rows.append({
            "host": h["host"],
            "status": "🟢 online" if online else "⚪ offline",
            "agent_id": h.get("agent_id"),
            "os": h.get("os"),
            "events": h.get("event_count"),
            "last_seen": fmt_ts(h["last_seen"]),
        })
    st.dataframe(pd.DataFrame(rows), width='stretch', hide_index=True)


# -- Live events ---------------------------------------------------------

def page_live_events():
    st.title("Live event feed")
    host = st.text_input("Filter by host (optional)")

    @st.fragment(run_every=f"{REFRESH}s")
    def feed():
        events = client.events(limit=200, host=host or None)
        st.caption(f"Showing {len(events)} most recent events "
                   f"(auto-refresh every {REFRESH}s)")
        if events:
            df = pd.DataFrame([{
                "time": fmt_ts(e["timestamp"]),
                "host": e["host"],
                "type": e["event_type"],
                "EventID": e["fields"].get("EventID"),
                "user": e["target_user"],
                "src_ip": e["src_ip"],
                "outcome": e["outcome"],
            } for e in events])
            st.dataframe(df, width='stretch', hide_index=True, height=600)

    feed()


PAGES = {
    "Overview": page_overview,
    "Incidents": page_incidents,
    "Search": page_search,
    "Hosts": page_hosts,
    "Live events": page_live_events,
}
PAGES[page]()

