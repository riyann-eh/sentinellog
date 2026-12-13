$ErrorActionPreference = "Stop"
$root = Split-Path -Parent $PSScriptRoot
Push-Location $root
try {
    # Hand-built Raycast-styled web UI (replaces the old Streamlit dashboard).
    # Serves the UI and proxies /api/* to the server defined in config.
    & ".\.venv\Scripts\python.exe" -m webui.serve
} finally {
    Pop-Location
}
