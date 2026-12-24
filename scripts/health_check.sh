#!/usr/bin/env bash
# Verify that the backend, database, model and dashboard are healthy.
set -uo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"
API_URL="${PHISHGUARD_API_URL:-http://127.0.0.1:8000}"
DASH_PORT="${PHISHGUARD_DASHBOARD_PORT:-8501}"
GREEN='\033[0;32m'; RED='\033[0;31m'; YELLOW='\033[1;33m'; NC='\033[0m'
FAILURES=0

check() {
    local label="$1"; shift
    if "$@" >/dev/null 2>&1; then
        echo -e "${GREEN}[ OK ]${NC} $label"
    else
        echo -e "${RED}[FAIL]${NC} $label"
        FAILURES=$((FAILURES + 1))
    fi
}

echo "PhishGuard AI health check"
echo "=========================="

check "API reachable at $API_URL" curl -fsS "$API_URL/health"
check "Swagger docs served" curl -fsS "$API_URL/docs"
check "Dashboard listening on port $DASH_PORT" curl -fsS "http://127.0.0.1:$DASH_PORT/_stcore/health"

if [ -f "storage/phishguard.db" ]; then
    echo -e "${GREEN}[ OK ]${NC} SQLite database present ($(du -h storage/phishguard.db | cut -f1))"
else
    echo -e "${RED}[FAIL]${NC} storage/phishguard.db is missing - run ./scripts/setup.sh"
    FAILURES=$((FAILURES + 1))
fi

if [ -f "models/phishing_model.joblib" ]; then
    echo -e "${GREEN}[ OK ]${NC} ML model present"
else
    echo -e "${YELLOW}[WARN]${NC} No ML model - run: python -m app.detection.ml_classifier --train"
fi

SAMPLES=$(find datasets -name '*.eml' 2>/dev/null | wc -l)
if [ "$SAMPLES" -ge 5 ]; then
    echo -e "${GREEN}[ OK ]${NC} $SAMPLES sample email(s) available"
else
    echo -e "${YELLOW}[WARN]${NC} Only $SAMPLES sample(s) - run: python scripts/generate_samples.py"
fi

if curl -fsS "$API_URL/health" 2>/dev/null | python3 -c "
import json,sys
data = json.load(sys.stdin)
print('  version      :', data['version'])
print('  database     :', data['database'])
print('  AI engine    :', data['ai_engine']['default_engine'])
print('  ML model     :', 'trained' if data['ml_model']['trained'] else 'not trained')
caps = data['capabilities']
print('  TI sources   :', ', '.join(k for k in ('virustotal','abuseipdb','urlhaus','phishtank') if caps.get(k)) or 'none configured')
print('  ext lookups  :', 'enabled' if caps['external_lookups_enabled'] else 'disabled')
" 2>/dev/null; then :; fi

echo "=========================="
if [ "$FAILURES" -eq 0 ]; then
    echo -e "${GREEN}All critical checks passed.${NC}"
    exit 0
fi
echo -e "${RED}$FAILURES check(s) failed.${NC}"
exit 1
