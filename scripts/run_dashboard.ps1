$ErrorActionPreference = "Stop"
$root = Split-Path -Parent $PSScriptRoot
Push-Location $root
try {
    & ".\.venv\Scripts\python.exe" -m streamlit run dashboard\app.py --server.port 8501
} finally {
    Pop-Location
}
