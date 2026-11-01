$ErrorActionPreference = "Stop"
$root = Split-Path -Parent $PSScriptRoot
Push-Location $root
try {
    & ".\.venv\Scripts\python.exe" -m uvicorn server.app:app --host 0.0.0.0 --port 8000
} finally {
    Pop-Location
}
