"""Alerting: notify an analyst when an incident crosses a severity threshold.

Channels are pluggable (console, Telegram, email). The AlertManager decides
*when* to alert (min-severity gate + dedup + escalation) and formats the
message; channels only deliver it.

Alert policy:
  - never alert below ``alerting.min_severity``
  - alert once when an incident first crosses the threshold
  - alert again only if severity *increased* and at least ``dedup_seconds`` have
    passed since the last alert for that incident (so one attack doesn't spam
    the phone, but a worsening attack still escalates)

Telegram messages carry an inline "Block" / "Dismiss" keyboard; the callback is
handled by the server's bot listener (Phase 2+), which calls ResponseManager.
"""

from __future__ import annotations

import smtplib
import time
from email.mime.text import MIMEText
from typing import TYPE_CHECKING, Optional, Protocol

import requests

from .models import Incident
from .storage import Storage

if TYPE_CHECKING:
    from .config import Config

STAGE_LABEL = {
    "recon": "Reconnaissance",
    "brute_force": "Brute force",
    "valid_access": "Valid account access",
    "execution": "Execution",
    "persistence": "Persistence",
    "privilege_escalation": "Privilege escalation",
}


def severity_band(sev: int) -> str:
    if sev >= 90:
        return "CRITICAL"
    if sev >= 70:
        return "HIGH"
    if sev >= 40:
        return "MEDIUM"
    return "LOW"


def format_incident(incident: Incident) -> str:
    """Plain-text incident summary used by all channels."""
    band = severity_band(incident.severity)
    stages = " -> ".join(STAGE_LABEL.get(s, s) for s in incident.stages)
    ips = [i[3:] for i in incident.identifiers if i.startswith("ip:")]
    users = [i[5:] for i in incident.identifiers if i.startswith("user:")]
    lines = [
        f"[{band}] Incident on {incident.host}  (score {incident.severity}/100)",
        f"{incident.title}",
        "",
        f"Attack chain: {stages}" if stages else "",
        f"Source IP(s): {', '.join(ips)}" if ips else "",
        f"Account(s):   {', '.join(users)}" if users else "",
        f"MITRE ATT&CK: {', '.join(incident.mitre)}" if incident.mitre else "",
        f"First seen:   {incident.first_seen.isoformat()}",
        f"Last seen:    {incident.last_seen.isoformat()}",
        f"Events:       {len(incident.event_ids)}",
        f"Incident ID:  {incident.incident_id}",
    ]
    return "\n".join(l for l in lines if l != "")


class Channel(Protocol):
    name: str
    def send(self, incident: Incident, text: str) -> bool: ...


class ConsoleChannel:
    name = "console"

    def send(self, incident: Incident, text: str) -> bool:
        print("\n" + "=" * 64)
        print("SENTINELLOG ALERT")
        print("=" * 64)
        print(text)
        print("=" * 64 + "\n")
        return True


class TelegramChannel:
    name = "telegram"

    def __init__(self, bot_token: str, chat_id: str):
        self.bot_token = bot_token
        self.chat_id = chat_id
        self.api = f"https://api.telegram.org/bot{bot_token}"

    def send(self, incident: Incident, text: str) -> bool:
        keyboard = {
            "inline_keyboard": [[
                {"text": "Block attacker", "callback_data": f"block:{incident.incident_id}"},
                {"text": "Dismiss", "callback_data": f"dismiss:{incident.incident_id}"},
            ]]
        }
        try:
            resp = requests.post(
                f"{self.api}/sendMessage",
                json={
                    "chat_id": self.chat_id,
                    "text": text,
                    "reply_markup": keyboard,
                    "disable_web_page_preview": True,
                },
                timeout=15,
            )
            if resp.status_code != 200:
                print(f"alerting: telegram send failed: {resp.status_code} {resp.text[:200]}")
                return False
            return True
        except Exception as exc:
            print(f"alerting: telegram error: {exc}")
            return False


class EmailChannel:
    name = "email"

    def __init__(self, conf: dict):
        self.conf = conf

    def send(self, incident: Incident, text: str) -> bool:
        c = self.conf
        try:
            msg = MIMEText(text)
            msg["Subject"] = f"[SentinelLog] {severity_band(incident.severity)} incident on {incident.host}"
            msg["From"] = c["from_addr"]
            msg["To"] = c["to_addr"]
            with smtplib.SMTP(c["smtp_host"], int(c.get("smtp_port", 587)), timeout=20) as s:
                s.starttls()
                s.login(c["username"], c["password"])
                s.sendmail(c["from_addr"], [c["to_addr"]], msg.as_string())
            return True
        except Exception as exc:
            print(f"alerting: email error: {exc}")
            return False


class AlertManager:
    def __init__(self, cfg: "Config"):
        self.min_severity = int(cfg.get("alerting.min_severity", 40))
        self.dedup_seconds = int(cfg.get("alerting.dedup_seconds", 300))
        self.channels: list[Channel] = self._build_channels(cfg)
        self._last_alert: dict[str, float] = {}

    def _build_channels(self, cfg: "Config") -> list[Channel]:
        wanted = cfg.get("alerting.channels", ["console"]) or ["console"]
        channels: list[Channel] = []
        for name in wanted:
            if name == "console":
                channels.append(ConsoleChannel())
            elif name == "telegram":
                tok = cfg.get("alerting.telegram.bot_token")
                chat = cfg.get("alerting.telegram.chat_id")
                if tok and chat:
                    channels.append(TelegramChannel(str(tok), str(chat)))
                else:
                    print("alerting: telegram requested but not configured; skipping")
            elif name == "email":
                conf = cfg.get("alerting.email")
                if conf and conf.get("smtp_host"):
                    channels.append(EmailChannel(conf))
                else:
                    print("alerting: email requested but not configured; skipping")
        if not channels:
            channels.append(ConsoleChannel())
        return channels

    def should_alert(self, incident: Incident) -> bool:
        if incident.severity < self.min_severity:
            return False
        if incident.alerted_severity == 0:
            return True  # first time crossing the threshold
        if incident.severity > incident.alerted_severity:
            # Escalating into a higher severity band (e.g. MEDIUM -> CRITICAL)
            # always alerts: that moment is the point of the tool. Same-band
            # increases respect the dedup window to avoid spam.
            if severity_band(incident.severity) != severity_band(incident.alerted_severity):
                return True
            last = self._last_alert.get(incident.incident_id, 0.0)
            return (time.time() - last) >= self.dedup_seconds
        return False

    def alert(self, incident: Incident, storage: Optional[Storage] = None) -> bool:
        if not self.should_alert(incident):
            return False
        text = format_incident(incident)
        sent_any = False
        for ch in self.channels:
            if ch.send(incident, text):
                sent_any = True
        incident.alerted_severity = incident.severity
        self._last_alert[incident.incident_id] = time.time()
        if storage is not None:
            storage.upsert_incident(incident)
        return sent_any


class AlertProcessor:
    """Pipeline processor: alert when the event advanced an incident."""

    def __init__(self, cfg: "Config"):
        self.manager = AlertManager(cfg)

    def __call__(self, event, storage: Storage) -> None:
        incident = getattr(event, "_incident", None)
        if incident is not None:
            self.manager.alert(incident, storage)
