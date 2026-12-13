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

Styling lives in ``dashboard/theme.py`` (Raycast dark design system). This file
stays about layout and data; it makes no behaviour or API changes.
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
from dashboard import theme as th
from sentinel.config import load_config

st.set_page_config(page_title="SentinelLog", page_icon="🛡", layout="wide")
th.inject()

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

# Severity helpers live in the theme module (single source of truth).
band = th.band
sev_badge = th.sev_badge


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
        open_count = sum(1 for i in incidents if i["status"] == "open")
        crit = sum(1 for i in incidents if i["severity"] >= 90)

        c1, c2, c3, c4 = st.columns(4)
        c1.markdown(th.metric_card("Events", h["events"]), unsafe_allow_html=True)
        c2.markdown(th.metric_card("Incidents", h["incidents"]), unsafe_allow_html=True)
        c3.markdown(th.metric_card("Open incidents", open_count), unsafe_allow_html=True)
        c4.markdown(
            th.metric_card("Critical", crit, accent=(th.CORAL if crit else None)),
            unsafe_allow_html=True,
        )

        st.write("")

        if incidents:
            df = pd.DataFrame(incidents)
            df["band"] = df["severity"].apply(band)

            col_a, col_b = st.columns(2)
            with col_a:
                st.subheader("Incidents by severity")
                counts = df["band"].value_counts().to_dict()
                st.altair_chart(th.severity_chart(counts), width="stretch")
            with col_b:
                events = client.events(limit=500)
                st.subheader("Events by type")
                if events:
                    edf = pd.DataFrame(events)
                    st.altair_chart(
                        th.event_type_chart(edf["event_type"].value_counts()),
                        width="stretch",
                    )
                else:
                    st.caption("No events yet.")

            st.subheader("Newest incidents")
            rows = []
            for inc in incidents[:8]:
                rows.append(
                    "<div class='sl-list-row'>"
                    f"<div>{sev_badge(inc['severity'])}</div>"
                    f"<div style='flex:1'><span class='t'>{th._esc(inc['title'])}</span><br>"
                    f"<span class='m'>{th._esc(inc['status'])} · {fmt_ts(inc['last_seen'])} "
                    f"· {inc['event_count']} events</span></div>"
                    "</div>"
                )
            th.card("".join(rows))
        else:
            st.info("No incidents yet. Replay the sample attack or run the agent.")

    live_metrics()


# -- Incidents -----------------------------------------------------------

def page_incidents():
    st.title("Incidents")
    status_filter = st.selectbox("Status", ["all", "open", "blocked", "closed"])
    incidents = client.incidents(status=None if status_filter == "all" else status_filter, limit=200)

    if not incidents:
        st.info("No incidents match.")
        return

    headers = ["severity", "status", "title", "host", "last seen", "events"]
    rows = []
    for i in incidents:
        rows.append([
            sev_badge(i["severity"]),
            th.status_pill(i["status"]),
            th._esc(i["title"]),
            th._esc(i["host"]),
            th._esc(fmt_ts(i["last_seen"])),
            th._esc(i["event_count"]),
        ])
    st.markdown(th.html_table(headers, rows), unsafe_allow_html=True)

    labels = {f"[{i['severity']}] {i['title'][:70]}": i["incident_id"] for i in incidents}
    choice = st.selectbox("Open incident", list(labels.keys()))
    if choice:
        render_incident_detail(labels[choice])


def render_incident_detail(incident_id: str):
    detail = client.incident(incident_id)
    inc = detail["incident"]

    st.markdown("---")

    # Header card: title, severity score, status, meta, chain, identifiers, mitre.
    meta = (
        f"<div class='sl-eyebrow'>INCIDENT</div>"
        f"<h3 style='margin:4px 0 8px'>{th._esc(inc['title'])}</h3>"
        f"<div style='display:flex;align-items:center;gap:16px;margin-bottom:12px'>"
        f"{th.score_number(inc['severity'])} &nbsp; {th.status_pill(inc['status'])}</div>"
        f"<div class='m' style='color:{th.SMOKE};font-family:{th.FONT_MONO};font-size:12px'>"
        f"host {th._esc(inc['host'])} &nbsp;·&nbsp; first {fmt_ts(inc['first_seen'])} "
        f"&nbsp;·&nbsp; last {fmt_ts(inc['last_seen'])}</div>"
        f"<div class='sl-eyebrow' style='margin-top:16px'>ATTACK CHAIN</div>"
        f"{th.pills(inc['stages'])}"
        f"<div class='sl-eyebrow'>IDENTIFIERS</div>{th.pills(inc['identifiers'])}"
    )
    if inc["mitre"]:
        meta += f"<div class='sl-eyebrow'>MITRE ATT&CK</div>{th.pills(inc['mitre'])}"
    th.card(meta)

    # Response controls (real Streamlit buttons; keyed so CSS can style Block).
    rc1, rc2, _ = st.columns([1, 1, 4])
    if rc1.button("Block attacker", key=f"block-{incident_id}"):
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
        st.markdown(th.mono_table(tdf), unsafe_allow_html=True)

    st.subheader("Detections")
    dets = detail["detections"]
    if dets:
        headers = ["severity", "rule", "mitre", "time"]
        rows = []
        for d in dets:
            rows.append([
                sev_badge(d["severity"]),
                th._esc(d["rule_title"]),
                th._esc(", ".join(d["mitre"])),
                th._esc(fmt_ts(d["timestamp"])),
            ])
        st.markdown(th.html_table(headers, rows), unsafe_allow_html=True)

    actions = detail["actions"]
    if actions:
        st.subheader("Response actions")
        headers = ["action", "target", "status", "detail", "time"]
        rows = []
        for a in actions:
            rows.append([
                th._esc(a["action"]),
                th._esc(a["target"]),
                th.status_pill(a["status"]),
                th._esc(a["detail"]),
                th._esc(fmt_ts(a["created_at"])),
            ])
        st.markdown(th.html_table(headers, rows), unsafe_allow_html=True)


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

    if st.button("Search"):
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
            st.markdown(th.mono_table(df), unsafe_allow_html=True)


# -- Hosts ---------------------------------------------------------------

def page_hosts():
    st.title("Monitored hosts")
    hosts = client.hosts()
    if not hosts:
        st.info("No hosts have reported yet.")
        return
    now = datetime.now(timezone.utc)
    headers = ["host", "status", "agent_id", "os", "events", "last seen"]
    rows = []
    for h in hosts:
        try:
            last = datetime.fromisoformat(h["last_seen"])
            online = (now - last).total_seconds() < 60
        except Exception:
            online = False
        rows.append([
            th._esc(h["host"]),
            th.host_status(online),
            th._esc(h.get("agent_id")),
            th._esc(h.get("os")),
            th._esc(h.get("event_count")),
            th._esc(fmt_ts(h["last_seen"])),
        ])
    st.markdown(th.html_table(headers, rows), unsafe_allow_html=True)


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
            st.markdown(th.mono_table(df), unsafe_allow_html=True)

    feed()


PAGES = {
    "Overview": page_overview,
    "Incidents": page_incidents,
    "Search": page_search,
    "Hosts": page_hosts,
    "Live events": page_live_events,
}
PAGES[page]()
