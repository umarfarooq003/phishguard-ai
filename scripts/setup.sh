#!/usr/bin/env bash
# PhishGuard AI - installation and first-run setup (Kali Linux / Debian).
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

GREEN='\033[0;32m'; YELLOW='\033[1;33m'; RED='\033[0;31m'; BLUE='\033[0;34m'; NC='\033[0m'
ok()   { echo -e "${GREEN}[ OK ]${NC} $*"; }
warn() { echo -e "${YELLOW}[WARN]${NC} $*"; }
err()  { echo -e "${RED}[FAIL]${NC} $*"; }
step() { echo -e "\n${BLUE}==>${NC} $*"; }

echo "============================================================"
echo " PhishGuard AI - setup"
echo " Defensive SOC tooling. Analysis only; no containment."
echo "============================================================"

# 1. Python version -----------------------------------------------------------
step "1/8 Checking the Python version"
PY="${PYTHON:-python3}"
if ! command -v "$PY" >/dev/null 2>&1; then
    err "python3 was not found. Install it with: sudo apt install -y python3 python3-venv python3-pip"
    exit 1
fi
PY_VER="$("$PY" -c 'import sys; print("%d.%d" % sys.version_info[:2])')"
PY_OK="$("$PY" -c 'import sys; print(1 if sys.version_info[:2] >= (3, 11) else 0)')"
if [ "$PY_OK" != "1" ]; then
    err "Python 3.11 or newer is required (found $PY_VER)."
    exit 1
fi
ok "Python $PY_VER"

# 2. Virtual environment ------------------------------------------------------
step "2/8 Creating the virtual environment"
if [ ! -d "venv" ]; then
    "$PY" -m venv venv || {
        err "venv creation failed. Install it with: sudo apt install -y python3-venv"
        exit 1
    }
    ok "venv created"
else
    ok "venv already exists"
fi
# shellcheck disable=SC1091
source venv/bin/activate
python -m pip install --quiet --upgrade pip setuptools wheel
ok "pip upgraded"

# 3. Dependencies -------------------------------------------------------------
step "3/8 Installing dependencies (this can take a few minutes)"
python -m pip install --quiet -r requirements.txt
ok "core dependencies installed"

if [ "${INSTALL_OPTIONAL:-0}" = "1" ]; then
    step "3b/8 Installing optional dependencies"
    python -m pip install -r requirements-optional.txt || warn "some optional packages failed to install"
else
    warn "Optional extras (WHOIS, .msg, YARA, LangGraph) were skipped."
    warn "Install them with: INSTALL_OPTIONAL=1 ./scripts/setup.sh"
fi

# 4. Storage directories ------------------------------------------------------
step "4/8 Creating storage directories"
mkdir -p storage/uploaded_emails storage/attachments_metadata storage/reports storage/logs models \
         datasets/phishing_emails datasets/legitimate_emails datasets/sample_iocs datasets/sample_cases
chmod 700 storage
ok "directories ready (storage/ is mode 700)"

# 5. Environment file ---------------------------------------------------------
step "5/8 Preparing the environment file"
if [ ! -f ".env" ]; then
    cp .env.example .env
    chmod 600 .env
    ok ".env created from .env.example (mode 600) - add API keys there if you have them"
else
    ok ".env already exists - left untouched"
fi

# 6. Database -----------------------------------------------------------------
step "6/8 Initialising the SQLite database"
python -c "from app.database.session import init_db; init_db(); print('tables created')"
ok "database initialised at storage/phishguard.db"

# 7. Samples + model ----------------------------------------------------------
step "7/8 Generating synthetic samples and training the demonstration model"
python scripts/generate_samples.py
python -m app.detection.ml_classifier --train >/dev/null 2>&1 && \
    ok "demonstration model trained (models/phishing_model.joblib)" || \
    warn "model training failed - the platform still runs; rules and AI agents do not need the model"

# 8. Capability report --------------------------------------------------------
step "8/8 Checking optional integrations"
python - <<'PYEOF'
from app.config import get_settings
from app.ai.graph import engine_status

settings = get_settings()
caps = settings.capability_report()
rows = [
    ("VirusTotal", caps["virustotal"], "set VIRUSTOTAL_API_KEY in .env"),
    ("AbuseIPDB", caps["abuseipdb"], "set ABUSEIPDB_API_KEY in .env"),
    ("URLhaus", caps["urlhaus"], "public endpoint, no key needed"),
    ("PhishTank", caps["phishtank"], "public endpoint, key only raises limits"),
    ("External lookups", caps["external_lookups_enabled"], "set PHISHGUARD_ENABLE_EXTERNAL_LOOKUPS=true"),
    ("LLM agents", caps["llm_agents"], engine_status().get("llm_unavailable_reason") or "ready"),
    ("Rule-based engine", True, "always available - no API key required"),
]
for name, enabled, hint in rows:
    mark = "enabled " if enabled else "disabled"
    print(f"    {name:<20} {mark}   {'' if enabled else '(' + hint + ')'}")
for module, label in (("whois", "python-whois (domain age)"),
                      ("extract_msg", "extract-msg (.msg support)"),
                      ("magic", "python-magic (MIME sniffing)"),
                      ("yara", "yara-python (attachment scanning)"),
                      ("langgraph", "langgraph (LLM agent graph)")):
    try:
        __import__(module)
        print(f"    {label:<34} installed")
    except ImportError:
        print(f"    {label:<34} not installed (optional)")
PYEOF

echo
echo "============================================================"
ok "Setup complete."
echo
echo "  Start everything:   ./scripts/start.sh"
echo "  Backend API:        http://127.0.0.1:8000"
echo "  Swagger docs:       http://127.0.0.1:8000/docs"
echo "  Dashboard:          http://127.0.0.1:8501"
echo "  Run the tests:      source venv/bin/activate && pytest -q"
echo
echo "  Services bind to 127.0.0.1 only. Do not expose them on a network"
echo "  without putting authentication in front of them first."
echo "============================================================"
