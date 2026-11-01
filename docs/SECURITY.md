# Security and hardening notes

SentinelLog handles sensitive data (security logs) and can take disruptive
actions (disabling accounts, blocking IPs), so the tool itself has to be
trustworthy. This is the current posture and what to do before any non-lab use.

## Authentication and transport

- **Agent -> server** calls require a shared `X-API-Key` (`server.agent_api_key`).
  Set a long random value in `config/secrets.yaml`, not the committed default.
- **Dashboard** has an optional password gate (`dashboard.password`). Enable it
  for anything beyond localhost.
- **Transport is plain HTTP** by default, which is fine only on an isolated
  host-only network. For real deployments terminate TLS in front of the server
  (a reverse proxy such as Caddy/nginx, or `uvicorn --ssl-keyfile/--ssl-certfile`)
  and point agents/dashboard at the `https://` URL.

## Secrets

- Tokens and passwords live in `config/secrets.yaml`, which is gitignored.
- Nothing logs secret values; only presence/absence is printed.
- Rotate the agent API key and any Telegram bot token if they leak.

## Response safety

- Response actions are **off by default** (`response.enabled: false`) and run in
  simulated mode until explicitly enabled.
- A **safe-list** (`response.safe_list_users`, `response.safe_list_ips`) prevents
  the tool from ever disabling your own admin account or blocking the server/host.
- Targets are validated against strict patterns and commands run without a shell,
  so a crafted username or IP in a log cannot inject a command.
- Every action (done / simulated / skipped / failed) is written to the audit
  table and shown on the incident.

## Least privilege

- The agent needs Administrator rights only to read the Security channel and to
  run containment commands. The server and dashboard do not need admin.
- Run the agent under a dedicated account where possible.

## Untrusted input

- Log contents are treated as data, never executed. Rendered command lines and
  script blocks are displayed as text in the dashboard.
- The Sigma loader rejects unsupported constructs instead of guessing, so a
  malformed or overly complex rule fails loudly rather than mis-matching.

## Data retention (not yet implemented)

- Events accumulate in SQLite indefinitely. Before production use, add a
  retention job (delete/compact events older than N days) and cap database size.
  This is tracked as future work.

## Reporting

For a class project this is a lab tool. Do not expose the server to the public
internet without the TLS, authentication and retention items above.
