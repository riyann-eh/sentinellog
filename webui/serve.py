"""Static server + API proxy for the SentinelLog web UI.

Why a proxy: the UI is plain HTML/CSS/JS with full control over the look (no
Streamlit). Serving it here and forwarding ``/api/*`` to the real server means:

  * the browser only talks to this origin  -> no CORS setup needed
  * the shared API key is attached server-side here, so it never ships to the
    browser and the read/respond endpoints keep working unchanged

This process is read-through only; it changes no server behaviour or data.

Run from the project root:

    python -m webui.serve

Then open http://127.0.0.1:8600  (configurable via env vars below).

Env overrides:
    SENTINEL_SERVER_URL   backend base URL        (default from config.yaml)
    SENTINEL_API_KEY      shared agent API key     (default from config.yaml)
    SENTINEL_UI_HOST      UI bind host             (default 127.0.0.1)
    SENTINEL_UI_PORT      UI bind port             (default 8600)
"""

from __future__ import annotations

import json
import os
import sys
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from sentinel.config import load_config

_cfg = load_config()
BACKEND = (os.environ.get("SENTINEL_SERVER_URL")
           or str(_cfg.get("dashboard.server_url", "http://127.0.0.1:8000"))).rstrip("/")
API_KEY = os.environ.get("SENTINEL_API_KEY") or str(_cfg.get("server.agent_api_key", ""))
UI_HOST = os.environ.get("SENTINEL_UI_HOST", "127.0.0.1")
UI_PORT = int(os.environ.get("SENTINEL_UI_PORT", "8600"))

INDEX_PATH = Path(__file__).resolve().parent / "index.html"


class Handler(BaseHTTPRequestHandler):
    server_version = "SentinelLogUI/1.0"

    # -- helpers ---------------------------------------------------------
    def _send(self, code: int, body, ctype: str = "application/json") -> None:
        data = body.encode("utf-8") if isinstance(body, str) else body
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        try:
            self.wfile.write(data)
        except (BrokenPipeError, ConnectionResetError):
            pass

    def _proxy(self, method: str) -> None:
        backend_path = self.path[len("/api"):]  # preserves the query string
        url = BACKEND + backend_path
        length = int(self.headers.get("Content-Length") or 0)
        payload = self.rfile.read(length) if length else None
        req = urllib.request.Request(url, data=payload, method=method)
        if API_KEY:
            req.add_header("X-API-Key", API_KEY)
        if payload is not None:
            req.add_header("Content-Type", "application/json")
        try:
            with urllib.request.urlopen(req, timeout=20) as r:
                self._send(r.status, r.read())
        except urllib.error.HTTPError as e:
            self._send(e.code, e.read())
        except Exception as e:  # backend down / refused
            self._send(502, json.dumps({"error": f"backend unreachable: {e}"}))

    # -- routes ----------------------------------------------------------
    def do_GET(self) -> None:
        if self.path.startswith("/api/"):
            return self._proxy("GET")
        if self.path == "/" or self.path.startswith("/?") or self.path == "/index.html":
            try:
                html = INDEX_PATH.read_text(encoding="utf-8")
            except OSError as e:
                return self._send(500, f"cannot read index.html: {e}", "text/plain")
            return self._send(200, html, "text/html; charset=utf-8")
        self._send(404, json.dumps({"error": "not found"}))

    def do_POST(self) -> None:
        if self.path.startswith("/api/"):
            return self._proxy("POST")
        self._send(404, json.dumps({"error": "not found"}))

    def log_message(self, *args) -> None:  # keep the console quiet
        pass


def main() -> None:
    print(f"SentinelLog UI  ->  http://{UI_HOST}:{UI_PORT}")
    print(f"proxying /api/* ->  {BACKEND}")
    if not API_KEY:
        print("warning: no API key configured; the Block action will be rejected by the server.")
    httpd = ThreadingHTTPServer((UI_HOST, UI_PORT), Handler)
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        print("\nshutting down.")
        httpd.shutdown()


if __name__ == "__main__":
    main()
