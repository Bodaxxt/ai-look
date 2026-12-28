#!/usr/bin/env bash
# Start AI Look backend API + frontend UI for a local trial.
set -e
cd "$(dirname "$0")/.."
PY="${PYTHON:-python3}"
[ -d .venv ] && PY=".venv/bin/python"
echo "Backend:  http://127.0.0.1:8420/api/v1/health"
echo "Frontend: http://127.0.0.1:5173"
"$PY" -m api.server --port 8420 &
BACK=$!
trap 'kill $BACK' EXIT
sleep 3
curl -s http://127.0.0.1:8420/api/v1/health || true
echo
cd website && npm ci && npm run dev
