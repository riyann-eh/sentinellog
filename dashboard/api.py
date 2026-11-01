"""Thin HTTP client the dashboard uses to talk to the SentinelLog server.

Keeping all network calls here means the Streamlit pages stay about layout, and
the dashboard works against a server on localhost (single-machine demo) or a
remote central server (multi-machine) with only a URL change.
"""

from __future__ import annotations

from typing import Any

import requests


class ApiClient:
    def __init__(self, base_url: str, api_key: str, timeout: float = 10.0):
        self.base = base_url.rstrip("/")
        self.headers = {"X-API-Key": api_key}
        self.timeout = timeout

    def _get(self, path: str, params: dict | None = None) -> Any:
        r = requests.get(f"{self.base}{path}", params=params,
                         headers=self.headers, timeout=self.timeout)
        r.raise_for_status()
        return r.json()

    def _post(self, path: str) -> Any:
        r = requests.post(f"{self.base}{path}", headers=self.headers, timeout=self.timeout)
        r.raise_for_status()
        return r.json()

    def health(self) -> dict:
        return self._get("/health")

    def events(self, limit: int = 100, host: str | None = None) -> list[dict]:
        params: dict[str, Any] = {"limit": limit}
        if host:
            params["host"] = host
        return self._get("/events", params)

    def search(self, **filters) -> list[dict]:
        params = {k: v for k, v in filters.items() if v}
        return self._get("/search", params)

    def incidents(self, status: str | None = None, limit: int = 100) -> list[dict]:
        params: dict[str, Any] = {"limit": limit}
        if status:
            params["status"] = status
        return self._get("/incidents", params)

    def incident(self, incident_id: str) -> dict:
        return self._get(f"/incidents/{incident_id}")

    def respond(self, incident_id: str) -> dict:
        return self._post(f"/incidents/{incident_id}/respond")

    def hosts(self) -> list[dict]:
        return self._get("/hosts")
