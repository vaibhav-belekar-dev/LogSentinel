#!/usr/bin/env bash
set -e

echo "Starting LogSentinel SIEM for Linux..."
docker compose up -d --build

echo "Waiting for SIEM backend on http://127.0.0.1:8080 ..."
until curl -sf http://127.0.0.1:8080/api/v1/health | grep -qE '"opensearch":"(green|yellow)"'; do
  sleep 3
done
echo "LogSentinel SIEM is ready at http://127.0.0.1:8080"

if [ "${1:-}" = "--with-agent" ]; then
  LOG_PATH="${2:-/var/log/auth.log}"
  echo "Starting Linux collector on $LOG_PATH..."
  .venv/bin/python collectors/linux/agent.py "$LOG_PATH" --server http://127.0.0.1:8080
fi