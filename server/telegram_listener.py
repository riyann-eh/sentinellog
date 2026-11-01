"""Background listener for Telegram inline-button callbacks.

When the analyst taps "Block attacker" on an alert, Telegram delivers a
callback_query to getUpdates. This listener long-polls for those callbacks and,
for ``block:<incident_id>``, runs the response actions; for
``dismiss:<incident_id>`` it closes the incident. It then answers the callback
and edits the original message so the phone reflects what happened.

Runs in a daemon thread so it never blocks the API. All storage/response work
goes through the shared lock so it can't race the ingest pipeline.
"""

from __future__ import annotations

import threading
import time

import requests

from sentinel.response import ResponseManager
from sentinel.storage import Storage


class TelegramListener:
    def __init__(self, bot_token: str, chat_id: str, storage: Storage,
                 response: ResponseManager, lock: threading.Lock):
        self.api = f"https://api.telegram.org/bot{bot_token}"
        self.chat_id = str(chat_id)
        self.storage = storage
        self.response = response
        self.lock = lock
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None
        self._offset = 0

    def start(self) -> None:
        self._thread = threading.Thread(target=self._run, daemon=True)
        self._thread.start()

    def stop(self) -> None:
        self._stop.set()

    def _run(self) -> None:
        while not self._stop.is_set():
            try:
                resp = requests.get(
                    f"{self.api}/getUpdates",
                    params={"timeout": 20, "offset": self._offset,
                            "allowed_updates": '["callback_query"]'},
                    timeout=30,
                )
                data = resp.json()
                for update in data.get("result", []):
                    self._offset = update["update_id"] + 1
                    cq = update.get("callback_query")
                    if cq:
                        self._handle_callback(cq)
            except Exception as exc:
                print(f"telegram listener: {exc}")
                time.sleep(3)

    def _handle_callback(self, cq: dict) -> None:
        data = cq.get("data", "")
        cq_id = cq.get("id")
        message = cq.get("message", {})
        action, _, incident_id = data.partition(":")

        text = "Unknown action."
        if action == "block":
            text = self._do_block(incident_id)
        elif action == "dismiss":
            text = self._do_dismiss(incident_id)

        # acknowledge the button press
        try:
            requests.post(f"{self.api}/answerCallbackQuery",
                          json={"callback_query_id": cq_id, "text": text[:180]},
                          timeout=15)
            if message:
                orig = message.get("text", "")
                requests.post(f"{self.api}/editMessageText",
                              json={"chat_id": self.chat_id,
                                    "message_id": message.get("message_id"),
                                    "text": f"{orig}\n\n--- {text}"},
                              timeout=15)
        except Exception as exc:
            print(f"telegram listener: ack failed: {exc}")

    def _do_block(self, incident_id: str) -> str:
        inc = self.storage.get_incident(incident_id)
        if inc is None:
            return "Incident not found."
        with self.lock:
            actions = self.response.respond_to_incident(inc)
        done = [a for a in actions if a.status in ("done", "simulated")]
        return (f"Response triggered: {len(done)} action(s). "
                f"Incident {inc.status}. "
                + "; ".join(f"{a.action}->{a.status}" for a in actions))

    def _do_dismiss(self, incident_id: str) -> str:
        inc = self.storage.get_incident(incident_id)
        if inc is None:
            return "Incident not found."
        inc.status = "closed"
        with self.lock:
            self.storage.upsert_incident(inc)
        return "Incident dismissed and closed."
