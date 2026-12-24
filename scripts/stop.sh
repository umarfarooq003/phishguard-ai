#!/usr/bin/env bash
# Stop the services this project started (by recorded PID only).
set -uo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"
PIDDIR="storage/run"
GREEN='\033[0;32m'; YELLOW='\033[1;33m'; NC='\033[0m'

stop_one() {
    local name="$1" file="$PIDDIR/$2"
    if [ ! -f "$file" ]; then
        echo -e "${YELLOW}[WARN]${NC} No PID file for $name - it may not have been started by start.sh"
        return
    fi
    local pid
    pid="$(cat "$file")"
    if kill -0 "$pid" 2>/dev/null; then
        kill "$pid" 2>/dev/null
        for _ in $(seq 1 20); do
            kill -0 "$pid" 2>/dev/null || break
            sleep 0.25
        done
        kill -0 "$pid" 2>/dev/null && kill -9 "$pid" 2>/dev/null
        echo -e "${GREEN}[ OK ]${NC} $name stopped (pid $pid)"
    else
        echo -e "${YELLOW}[WARN]${NC} $name (pid $pid) was not running"
    fi
    rm -f "$file"
}

stop_one "Dashboard" "dashboard.pid"
stop_one "API" "api.pid"
echo "Done."
