"""Response actions: disable an account, kill a session, block an IP.

These are the "contain the attack" actions the analyst triggers (from the
Telegram Block button, the dashboard, or an auto-response policy). Each action
is recorded as a ResponseAction audit row regardless of outcome.

Safety rails:
  - Nothing runs unless ``response.enabled`` is true in config; otherwise the
    action is recorded with status ``simulated``.
  - Accounts/IPs on the safe-list are never touched (status ``skipped``). This
    is what stops the tool locking you out of your own admin account or box.
  - Targets are validated against strict patterns before being passed to any
    command, and commands run without a shell (no string interpolation into a
    shell), so a malicious username/IP can't inject commands.

On non-Windows hosts the OS commands can't run; actions are marked ``simulated``
so the rest of the system (and the demo) still works off-VM.
"""

from __future__ import annotations

import platform
import re
import subprocess
from typing import TYPE_CHECKING

from .models import Incident, ResponseAction
from .storage import Storage

if TYPE_CHECKING:
    from .config import Config

IS_WINDOWS = platform.system() == "Windows"

_USER_RE = re.compile(r"^[A-Za-z0-9._$\-\\]{1,64}$")
_IP_RE = re.compile(r"^[0-9a-fA-F:.]{3,45}$")

FIREWALL_RULE_PREFIX = "SentinelLog Block"


class ResponseManager:
    def __init__(self, storage: Storage, cfg: "Config"):
        self.storage = storage
        self.enabled = bool(cfg.get("response.enabled", False))
        self.safe_users = {u.lower() for u in cfg.get("response.safe_list_users", []) or []}
        self.safe_ips = set(cfg.get("response.safe_list_ips", []) or [])

    # -- individual actions ----------------------------------------------

    def disable_account(self, incident_id: str, host: str, user: str) -> ResponseAction:
        if user.lower() in self.safe_users:
            return self._record(incident_id, host, "disable_account", user,
                                 "skipped", "user on safe-list")
        if not _USER_RE.match(user):
            return self._record(incident_id, host, "disable_account", user,
                                 "failed", "invalid username")
        return self._run(
            incident_id, host, "disable_account", user,
            ["net", "user", user, "/active:no"],
        )

    def block_ip(self, incident_id: str, host: str, ip: str) -> ResponseAction:
        if ip in self.safe_ips:
            return self._record(incident_id, host, "block_ip", ip,
                                 "skipped", "ip on safe-list")
        if not _IP_RE.match(ip):
            return self._record(incident_id, host, "block_ip", ip,
                                 "failed", "invalid ip")
        return self._run(
            incident_id, host, "block_ip", ip,
            ["netsh", "advfirewall", "firewall", "add", "rule",
             f"name={FIREWALL_RULE_PREFIX} {ip}", "dir=in", "action=block",
             f"remoteip={ip}"],
        )

    def kill_session(self, incident_id: str, host: str, user: str) -> ResponseAction:
        if user.lower() in self.safe_users:
            return self._record(incident_id, host, "kill_session", user,
                                 "skipped", "user on safe-list")
        if not _USER_RE.match(user):
            return self._record(incident_id, host, "kill_session", user,
                                 "failed", "invalid username")
        # Best-effort: find the user's session id via quser, then logoff.
        if self.enabled and IS_WINDOWS:
            try:
                sid = self._find_session_id(user)
                if sid is None:
                    return self._record(incident_id, host, "kill_session", user,
                                        "done", "no active session found")
                proc = subprocess.run(["logoff", sid], capture_output=True,
                                      text=True, timeout=15)
                status = "done" if proc.returncode == 0 else "failed"
                detail = proc.stderr.strip() or f"logoff session {sid}"
                return self._record(incident_id, host, "kill_session", user, status, detail)
            except Exception as exc:
                return self._record(incident_id, host, "kill_session", user,
                                    "failed", str(exc))
        return self._record(incident_id, host, "kill_session", user,
                            "simulated", "would log off active session")

    # -- incident-level orchestration ------------------------------------

    def respond_to_incident(self, incident: Incident) -> list[ResponseAction]:
        """Contain a whole incident: block the attacker IP, disable and log off
        every non-safe account involved."""
        actions: list[ResponseAction] = []
        ips = [i[3:] for i in incident.identifiers if i.startswith("ip:")]
        users = [i[5:] for i in incident.identifiers if i.startswith("user:")]

        for ip in ips:
            actions.append(self.block_ip(incident.incident_id, incident.host, ip))
        for user in users:
            actions.append(self.disable_account(incident.incident_id, incident.host, user))
            actions.append(self.kill_session(incident.incident_id, incident.host, user))

        # mark the incident contained
        if incident.status == "open":
            incident.status = "blocked"
            self.storage.upsert_incident(incident)
        return actions

    # -- helpers ----------------------------------------------------------

    def _find_session_id(self, user: str) -> str | None:
        proc = subprocess.run(["quser"], capture_output=True, text=True, timeout=15)
        for line in proc.stdout.splitlines()[1:]:
            parts = line.split()
            if parts and parts[0].lstrip(">").lower() == user.lower():
                # session id is the numeric column; find first all-digit token
                for tok in parts[1:]:
                    if tok.isdigit():
                        return tok
        return None

    def _run(self, incident_id: str, host: str, action: str, target: str,
             cmd: list[str]) -> ResponseAction:
        if not self.enabled:
            return self._record(incident_id, host, action, target,
                                 "simulated", f"would run: {' '.join(cmd)}")
        if not IS_WINDOWS:
            return self._record(incident_id, host, action, target,
                                 "simulated", "non-Windows host")
        try:
            proc = subprocess.run(cmd, capture_output=True, text=True, timeout=20)
            status = "done" if proc.returncode == 0 else "failed"
            detail = (proc.stdout + proc.stderr).strip()[:500] or " ".join(cmd)
            return self._record(incident_id, host, action, target, status, detail)
        except Exception as exc:
            return self._record(incident_id, host, action, target, "failed", str(exc))

    def _record(self, incident_id: str, host: str, action: str, target: str,
                status: str, detail: str) -> ResponseAction:
        ra = ResponseAction(
            incident_id=incident_id, host=host, action=action,
            target=target, status=status, detail=detail,
        )
        self.storage.add_action(ra)
        return ra
