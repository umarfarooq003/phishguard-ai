#!/usr/bin/env bash
# Start the PhishGuard AI backend and dashboard, both bound to 127.0.0.1.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

GREEN='\033[0;32m'; YELLOW='\033[1;33m'; RED='\033[0;31m'; NC='\033[0m'
API_HOST="${PHISHGUARD_API_HOST:-127.0.0.1}"
API_PORT="${PHISHGUARD_API_PORT:-8000}"
DASH_PORT="${PHISHGUARD_DASHBOARD_PORT:-8501}"
PIDDIR="storage/run"
mkdir -p "$PIDDIR" storage/logs

if [ -d "venv" ]; then
    # shellcheck disable=SC1091
    source venv/bin/activate
else
    echo -e "${YELLOW}[WARN]${NC} No venv found - using the system Python. Run ./scripts/setup.sh first."
fi

port_busy() { (command -v ss >/dev/null && ss -ltn "sport = :$1" 2>/dev/null | grep -q LISTEN) || \
              (command -v lsof >/dev/null && lsof -iTCP:"$1" -sTCP:LISTEN >/dev/null 2>&1); }

for port in "$API_PORT" "$DASH_PORT"; do
    if port_busy "$port"; then
        echo -e "${RED}[FAIL]${NC} Port $port is already in use. Run ./scripts/stop.sh first."
        exit 1
    fi
done

echo "Starting the PhishGuard AI backend on http://$API_HOST:$API_PORT ..."
nohup python -m uvicorn app.main:app --host "$API_HOST" --port "$API_PORT" \
    >> storage/logs/api.log 2>&1 &
echo $! > "$PIDDIR/api.pid"

for _ in $(seq 1 40); do
    if curl -fsS "http://$API_HOST:$API_PORT/health" >/dev/null 2>&1; then break; fi
    sleep 0.5
done
if curl -fsS "http://$API_HOST:$API_PORT/health" >/dev/null 2>&1; then
    echo -e "${GREEN}[ OK ]${NC} API is up (logs: storage/logs/api.log)"
else
    echo -e "${RED}[FAIL]${NC} The API did not become healthy. Check storage/logs/api.log"
    exit 1
fi

echo "Starting the Streamlit dashboard on http://127.0.0.1:$DASH_PORT ..."
PHISHGUARD_API_URL="http://$API_HOST:$API_PORT" nohup python -m streamlit run dashboard/Home.py \
    --server.address 127.0.0.1 --server.port "$DASH_PORT" --server.headless true \
    >> storage/logs/dashboard.log 2>&1 &
echo $! > "$PIDDIR/dashboard.pid"
sleep 3
echo -e "${GREEN}[ OK ]${NC} Dashboard starting (logs: storage/logs/dashboard.log)"

cat <<INFO

============================================================
 PhishGuard AI is running
------------------------------------------------------------
 Backend API    http://$API_HOST:$API_PORT
 Swagger docs   http://$API_HOST:$API_PORT/docs
 Dashboard      http://127.0.0.1:$DASH_PORT

 Stop with:     ./scripts/stop.sh
 Health check:  ./scripts/health_check.sh
============================================================
INFO
