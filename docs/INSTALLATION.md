# Installation guide

PhishGuard AI runs entirely on a single Kali Linux VM. No second VM, no GPU and
no commercial tooling is required.

## Requirements

| | Minimum | Used during development |
|---|---|---|
| OS | Debian-based Linux (Kali, Ubuntu) | Kali Linux |
| Python | 3.11 | 3.11 / 3.13 |
| RAM | 4 GB | 16 GB |
| Disk | ~2 GB (1.5 GB of it the virtualenv) | 256 GB SSD |
| GPU | none | none |
| Network | none required | none required |

The platform performs a complete investigation offline. Network access is only
needed to install packages and, optionally, for threat-intelligence lookups.

## Quick install

```bash
git clone <your-repo-url> phishguard-ai
cd phishguard-ai
chmod +x scripts/*.sh
./scripts/setup.sh
```

The script runs eight steps and stops with a clear message if any fails:

1. Check the Python version (3.11+ required).
2. Create `venv/` and upgrade pip.
3. Install `requirements.txt`.
4. Create `storage/` (mode 700) and the dataset/model directories.
5. Copy `.env.example` to `.env` (mode 600) if it does not exist.
6. Initialise the SQLite schema.
7. Generate the five synthetic sample emails and train the demonstration model.
8. Print a capability report showing which optional integrations are available.

### Optional extras

```bash
INSTALL_OPTIONAL=1 ./scripts/setup.sh
```

| Package | Adds | Without it |
|---|---|---|
| `python-whois` | WHOIS lookups and domain age | Domain age is reported as **unknown** |
| `extract-msg` | Outlook `.msg` parsing | `.msg` uploads return a warning asking for `.eml` |
| `python-magic` | libmagic MIME sniffing | Built-in magic-byte signatures are used |
| `yara-python` | YARA attachment scanning | YARA scanning is skipped |
| `langgraph`, `langchain-openai`, `openai` | LLM agent orchestration | The local rule-based engine runs the full investigation |

`python-magic` needs the system library:

```bash
sudo apt install -y libmagic1
```

## Manual installation

```bash
sudo apt update
sudo apt install -y python3 python3-venv python3-pip

python3 -m venv venv
source venv/bin/activate
pip install --upgrade pip setuptools wheel
pip install -r requirements.txt

mkdir -p storage/{uploaded_emails,attachments_metadata,reports,logs} models
chmod 700 storage
cp .env.example .env && chmod 600 .env

python -c "from app.database.session import init_db; init_db()"
python scripts/generate_samples.py
python -m app.detection.ml_classifier --train
```

## Verifying the installation

```bash
./scripts/start.sh
./scripts/health_check.sh
pytest -q
```

Expected: all health checks pass and the test suite reports 230 passed.

## Running the services

```bash
./scripts/start.sh     # background, PIDs in storage/run/
./scripts/stop.sh      # stops only the processes start.sh launched
./scripts/health_check.sh
```

Foreground, for development:

```bash
source venv/bin/activate
uvicorn app.main:app --host 127.0.0.1 --port 8000 --reload
# in a second terminal
streamlit run dashboard/Home.py --server.address 127.0.0.1 --server.port 8501
```

| Service | URL |
|---|---|
| API | <http://127.0.0.1:8000> |
| Swagger | <http://127.0.0.1:8000/docs> |
| ReDoc | <http://127.0.0.1:8000/redoc> |
| Dashboard | <http://127.0.0.1:8501> |

Both bind to `127.0.0.1`. There is no authentication layer, so do not expose them
on a network without putting an authenticating reverse proxy in front.

## Configuration reference

All settings live in `.env`; see `.env.example` for the annotated template.

| Variable | Default | Purpose |
|---|---|---|
| `PHISHGUARD_API_HOST` | `127.0.0.1` | API bind address |
| `PHISHGUARD_API_PORT` | `8000` | API port |
| `PHISHGUARD_API_URL` | `http://127.0.0.1:8000` | Where the dashboard looks for the API |
| `PHISHGUARD_DASHBOARD_PORT` | `8501` | Streamlit port |
| `PHISHGUARD_DB_URL` | `sqlite:///storage/phishguard.db` | Database URL |
| `PHISHGUARD_MAX_UPLOAD_BYTES` | `10485760` | Upload size limit (10 MB) |
| `PHISHGUARD_ENABLE_EXTERNAL_LOOKUPS` | `false` | Master switch for every outbound lookup |
| `PHISHGUARD_HTTP_TIMEOUT` | `10` | Outbound request timeout (seconds) |
| `PHISHGUARD_RATE_LIMIT_PER_MINUTE` | `20` | Per-source outbound rate limit |
| `PHISHGUARD_TI_CACHE_TTL` | `3600` | Threat-intel cache lifetime |
| `PHISHGUARD_LOG_LEVEL` | `INFO` | Log level |
| `VIRUSTOTAL_API_KEY` | – | Optional |
| `ABUSEIPDB_API_KEY` | – | Optional |
| `URLHAUS_AUTH_KEY` | – | Optional (public endpoint works without it) |
| `PHISHTANK_API_KEY` | – | Optional (raises rate limits) |
| `OPENAI_API_KEY` | – | Optional; the local engine runs without it |
| `PHISHGUARD_OPENAI_MODEL` | `gpt-4o-mini` | Model used when a key is present |

Keys are read from the environment only. They are never written to the database,
never included in a report and never logged.

## Upgrading

```bash
git pull
source venv/bin/activate
pip install -r requirements.txt --upgrade
python -c "from app.database.session import init_db; init_db()"   # creates new tables
pytest -q
```

`init_db()` creates missing tables but does not migrate existing ones. For a
schema change on a database you care about, export your reports first, or add
Alembic.

## Uninstalling

```bash
./scripts/stop.sh
rm -rf venv storage models/*.joblib models/model_metadata.json
```

`storage/` holds uploaded emails, the database and generated reports. Treat it
as evidence and dispose of it according to your organisation's policy.

## Common installation problems

| Problem | Fix |
|---|---|
| `python3: command not found` | `sudo apt install -y python3 python3-venv python3-pip` |
| `ensurepip is not available` | `sudo apt install -y python3-venv` |
| `error: externally-managed-environment` | Activate the venv first: `source venv/bin/activate` |
| `Permission denied: ./scripts/setup.sh` | `chmod +x scripts/*.sh` |
| ReportLab wheel fails to build | `sudo apt install -y build-essential python3-dev libfreetype6-dev` |
| `ImportError: failed to find libmagic` | `sudo apt install -y libmagic1`, or simply skip `python-magic` |
| scikit-learn install is very slow | Expected on a low-core VM; it compiles nothing but the wheels are large |
| `tldextract` tries to reach publicsuffix.org | It should not: the project forces the bundled offline snapshot. If you see this, you are not running `app.url_analysis.typosquatting.registrable_domain`. |
