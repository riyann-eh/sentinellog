# Image for the SentinelLog server and dashboard.
# The agent is NOT containerized: it reads the host's Windows event log and runs
# on the monitored machine directly.
FROM python:3.11-slim

WORKDIR /app

# System certs for outbound HTTPS (Telegram alerts).
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates \
    && rm -rf /var/lib/apt/lists/*

COPY requirements.txt .
# pywin32 is marked win32-only in requirements and is skipped on Linux.
RUN pip install --no-cache-dir -r requirements.txt

COPY sentinel/ ./sentinel/
COPY server/ ./server/
COPY dashboard/ ./dashboard/
COPY rules/ ./rules/
COPY config/ ./config/

EXPOSE 8000 8501

# Default command runs the API server; compose overrides it for the dashboard.
CMD ["python", "-m", "uvicorn", "server.app:app", "--host", "0.0.0.0", "--port", "8000"]
