# PhishGuard AI

**AI-assisted phishing email investigation and SOC triage platform**

PhishGuard AI takes a suspicious `.eml` file and produces the artefacts an L1 SOC
analyst actually needs: a parsed email, header and authentication analysis, static
URL and attachment assessment, extracted IOCs, an explainable risk score, MITRE
ATT&CK mappings, an AI-assisted investigation narrative and a professional
incident report, without executing an attachment, opening a link, or sending
anything to a third party unless the analyst explicitly asks for it.

```
.eml  ->  parse  ->  headers / SPF-DKIM-DMARC  ->  URLs + domains  ->  attachments
      ->  IOCs   ->  rules + ML  ->  explainable risk score  ->  ATT&CK  ->  AI agents
      ->  analyst decision  ->  PDF / JSON / CSV incident report
```


## Contents

- [Problem statement](#problem-statement)
- [What it does](#what-it-does)
- [Design principles](#design-principles)
- [Technology stack](#technology-stack)
- [Architecture](#architecture)
- [Installation](#installation)
- [Configuration](#configuration)
- [Using the platform](#using-the-platform)
- [API documentation](#api-documentation)
- [Testing](#testing)
- [Screenshots](#screenshots)
- [Troubleshooting](#troubleshooting)
- [Limitations](#limitations)
- [Future improvements](#future-improvements)
- [Legal and ethical use](#legal-and-ethical-use)


## Problem statement

Phishing remains the most common initial-access vector, and the first person to
look at a reported email is usually a tier-1 analyst working through a queue.
That triage is repetitive and easy to get wrong in two directions: a rushed
"looks fine" closes a real incident, and a rushed "escalate" burns L2 time.

The work itself is mechanical (read the headers, check authentication results,
look at where the links really go, hash the attachments, pull out the IOCs), but
it is spread across half a dozen tools and the reasoning rarely survives into the
ticket. PhishGuard AI does the mechanical part consistently, shows its reasoning
for every point of risk it assigns, and leaves the verdict to the analyst.

## What it does

| Capability | Detail |
|---|---|
| **Email parsing** | `.eml`, `.txt` and (optionally) `.msg`; sender, recipients, CC/BCC, subject, dates, Message-ID, MIME structure, both bodies, attachment metadata. The original file is preserved byte-for-byte and SHA-256 hashed as evidence. |
| **Header investigation** | Received-chain reconstruction, From/Reply-To/Return-Path comparison, Message-ID domain checks, display-name impersonation, bulk-mailer fingerprints. |
| **Authentication analysis** | SPF/DKIM/DMARC verdicts **as recorded by the receiving mail server**, plus alignment assessment and optional DNS policy checks. |
| **URL analysis** | Extraction from text, HTML anchors and link attributes; 21 static indicators including IP-literal hosts, the `@` trick, shorteners, punycode, lookalike domains, brand-in-subdomain, open-redirect nesting and link-text/destination mismatch. |
| **Domain analysis** | Registrable-domain extraction (offline public-suffix snapshot), punycode and mixed-script detection, typosquatting and homoglyph matching, optional WHOIS/DNS lookups. |
| **Attachment analysis** | Filename, extension, MIME, magic-byte signature, SHA-256/MD5, double extensions, extension/signature mismatch, macro-capable formats, in-memory ZIP inspection with entry/size/depth/traversal limits, optional YARA. |
| **IOC extraction** | IPv4, domains, URLs, email addresses, SHA-256/MD5 hashes and filenames, each with source location, confidence and related finding references. CSV/JSON export. |
| **Detection** | 78 explainable rules across 11 families, plus a scikit-learn classifier and an AI-assisted layer. |
| **Risk scoring** | 0–100 with a full per-finding breakdown, category weights, diminishing returns and caps. Confidence is tracked **separately** from severity. |
| **MITRE ATT&CK** | 21 bundled phishing-relevant techniques; mapping only where a specific finding supports it, with technique ID, name, tactic, explanation, supporting findings and confidence. |
| **AI investigation** | Six agents (email, header, URL, threat intel, ATT&CK, reporting) orchestrated by LangGraph when an OpenAI key is present, or by the built-in local engine otherwise. |
| **Case management** | Case IDs, priority, status workflow, analyst notes, analyst verdict that can override the tool's assessment, full audit trail. |
| **Reporting** | 17-section PDF, complete JSON payload and CSV export, with verified / suspected / AI-generated content labelled throughout. |

## Design principles

These are enforced in code and covered by tests, not just stated here.

1. **Nothing is fabricated.** Missing data is reported as *unknown*, never as a
   negative finding. Domain age with no WHOIS record is `unknown`. An email with
   no `Authentication-Results` header has unknown SPF/DKIM/DMARC, not failed.
2. **Every risk point traces to a finding.** Each finding has a stable reference
   (`F-001`, `F-002`, …) and the score breakdown lists the findings that produced
   each category's points.
3. **Confidence is not severity.** Severity answers *how bad would this be*;
   confidence answers *how good is the evidence*. They are computed separately
   and reported separately.
4. **Corroboration is required for escalation.** A single weak indicator cannot
   produce a Critical severity; that needs at least three independent evidence
   categories. The ML score contributes at most 12 of 100 points and can never on
   its own produce a phishing verdict.
5. **Nothing leaves the host without consent.** Threat-intel lookups, WHOIS/DNS
   queries, redirect following and AI-provider calls are each opt-in per request.
   Email bodies and attachment files are never uploaded anywhere.
6. **Email content is data, never instructions.** Prompt-injection attempts are
   detected, reported as a finding, and neutralised before any text reaches a
   model. Agent citations are validated against real findings, so an agent cannot
   invent evidence.
7. **The platform never contains.** It does not delete mail, block IPs, change
   firewall rules or disable accounts. It recommends; a human approves and acts.

## Technology stack

**Backend** Python 3.11+, FastAPI, Uvicorn, Pydantic v2 ·
**Frontend** Streamlit, Plotly, Pandas ·
**Database** SQLite with SQLAlchemy 2.0 ·
**Email** stdlib `email`, BeautifulSoup4, email-validator ·
**URL/domain** urllib, Requests, dnspython, tldextract, ipaddress ·
**ML** scikit-learn, NumPy, Joblib ·
**AI** LangGraph + langchain-openai (optional) with a local rule-based fallback ·
**Threat intel** VirusTotal, AbuseIPDB, URLhaus, PhishTank (all optional) ·
**Reporting** ReportLab, JSON, CSV · **Testing** Pytest, HTTPX

Everything except the optional extras is pinned in `requirements.txt`.

## Architecture

```
phishguard-ai/
├── app/
│   ├── main.py                 FastAPI application (34 endpoints)
│   ├── config.py               settings, capability flags, severity bands
│   ├── pipeline.py             upload -> analyse -> enrich -> AI orchestration
│   ├── api/                    routes + Pydantic schemas
│   ├── email_analysis/         parser, headers, sender, authentication, attachments, HTML
│   ├── url_analysis/           extraction, static analysis, domains, redirects, typosquatting
│   ├── detection/              rules, features, ML classifier, risk scoring, confidence
│   ├── ioc/                    extraction, validation, correlation
│   ├── threat_intel/           VT / AbuseIPDB / URLhaus / PhishTank + enrichment
│   ├── ai/                     LangGraph graph, local fallback engine, 6 agents, prompts
│   ├── mitre/                  ATT&CK subset + mapping engine
│   ├── database/               models, session, repository
│   ├── reporting/              PDF, JSON, CSV, response recommendations
│   └── utils/                  security, validators, logging, timestamps
├── dashboard/                  Streamlit SOC UI (Home + 8 pages)
├── datasets/                   5 synthetic sample emails
├── tests/                      230 tests
├── scripts/                    setup / start / stop / health_check / generate_samples
└── docs/                       installation, user guide, architecture, API, security, report
```

See [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) for the data flow and schema.

## Installation

Tested on Kali Linux with Python 3.11+. Requires about 1.5 GB of disk for the
virtual environment.

```bash
git clone <your-repo-url> phishguard-ai
cd phishguard-ai
chmod +x scripts/*.sh
./scripts/setup.sh
```

The setup script checks the Python version, creates `venv/`, installs
dependencies, creates the storage tree, initialises SQLite, generates the five
synthetic sample emails, trains the demonstration model and prints a capability
report.

Optional extras (WHOIS lookups, `.msg` support, libmagic, YARA, LangGraph):

```bash
INSTALL_OPTIONAL=1 ./scripts/setup.sh
```

Full details, including a manual install without the script, are in
[docs/INSTALLATION.md](docs/INSTALLATION.md).

## Configuration

Copy `.env.example` to `.env` and edit it. **Every integration is optional**:
the platform performs a complete investigation with an empty `.env`.

```bash
PHISHGUARD_ENABLE_EXTERNAL_LOOKUPS=false   # master switch for ALL outbound lookups
VIRUSTOTAL_API_KEY=                        # optional
ABUSEIPDB_API_KEY=                         # optional
OPENAI_API_KEY=                            # optional; local engine runs without it
```

Even with keys configured and the master switch on, every lookup still requires
per-request analyst consent.

## Using the platform

```bash
./scripts/start.sh          # starts both services, bound to 127.0.0.1
```

| Service | URL |
|---|---|
| Dashboard | <http://127.0.0.1:8501> |
| API | <http://127.0.0.1:8000> |
| Swagger UI | <http://127.0.0.1:8000/docs> |

Stop with `./scripts/stop.sh`, check with `./scripts/health_check.sh`.

### Investigating a phishing email

1. **Email Investigation > Upload** a `.eml` file. The original is stored and
   hashed; parser warnings are shown if the message is malformed.
2. **Run full analysis.** Headers, authentication, URLs, attachments, content
   rules, IOC extraction, ML scoring and ATT&CK mapping run offline.
3. **Review the findings.** Each is labelled `confirmed`, `suspicious` or
   `unverified` and carries its evidence and weight. The score breakdown shows
   exactly which findings produced which points.
4. **Drill in** on the Header, URL and IOC pages.
5. **Optionally enrich** on the Threat Intelligence page. You must tick the
   consent box; only indicator values are sent.
6. **Run the AI investigation** from the AI Investigator page and ask questions
   about the case.
7. **Record your verdict** on the case, including your reasoning if you are
   overriding the tool.
8. **Generate the report** as PDF, JSON or CSV.

### Working through the five sample emails

```bash
python scripts/generate_samples.py    # already run by setup.sh
```

| Sample | Expected outcome |
|---|---|
| `sample_1_suspicious_password_reset.eml` | Critical: DMARC fail, lookalike sender, credential link, hidden content, tracking pixel |
| `sample_2_fake_invoice.eml` | Critical: double-extension attachment, macro document, payment-redirection language |
| `sample_3_account_verification.eml` | Critical: in-body password form, Reply-To mismatch, IP-literal URL, shortener |
| `sample_4_legitimate_business.eml` | Informational: aligned SPF/DKIM/DMARC, ordinary content |
| `sample_5_internal_it_notification.eml` | Informational: realistic internal notice, no indicators |

All five use RFC 2606 reserved domains and RFC 5737 documentation IP ranges, so
no link in them can reach real infrastructure.

### Generating a final SOC incident report

Dashboard: **Incident Reports > Generate**, pick the case and the formats.

API:

```bash
curl -X POST http://127.0.0.1:8000/reports/generate \
  -H 'Content-Type: application/json' \
  -d '{"case_id":"PG-2026-0001","formats":["pdf","json","csv"],"generated_by":"analyst"}'
```

The PDF has 17 sections covering case identification, the email and its SHA-256,
executive summary, header analysis, authentication findings, URL analysis,
attachment analysis, IOCs, threat-intelligence results with attribution,
detection findings, the risk breakdown, ATT&CK mappings, the AI investigation and
its hypotheses, analyst findings, recommended response, limitations and
conclusion.

## API documentation

34 endpoints. Full reference in [docs/API_DOCUMENTATION.md](docs/API_DOCUMENTATION.md);
interactive Swagger at `/docs`.

```
GET    /health                                  capability + liveness report
POST   /emails/upload                           upload an email
GET    /emails                                  list emails
GET    /emails/{id}                             parsed email (HTML sanitised)
POST   /emails/{id}/analyze                     run the offline analysis chain
GET    /emails/{id}/findings                    findings with references
GET    /emails/{id}/iocs                        extracted indicators
GET    /emails/{id}/mitre                       ATT&CK mappings
GET    /emails/{id}/risk                        risk assessment + breakdown
POST   /emails/{id}/enrich                      threat intel (consent required)
POST   /investigations                          open a case
GET    /investigations                          list cases
GET    /investigations/{case_id}                case detail
PATCH  /investigations/{case_id}                update status / verdict
POST   /investigations/{case_id}/notes          add an analyst note
POST   /investigations/{case_id}/ai-investigation   run the agent workflow
POST   /investigations/{case_id}/ai-question    ask about the evidence
GET    /investigations/{case_id}/evidence       the evidence pack the agents see
POST   /reports/generate                        PDF / JSON / CSV
GET    /reports                                 report history
GET    /reports/{id}/download                   download a report
```

Plus `/analysis/url`, `/analysis/redirects`, `/analysis/domain`,
`/analysis/model`, `/analysis/model/train`, `/iocs`, `/iocs/export`,
`/threat-intel/sources`, `/threat-intel/results`, `/mitre/techniques`, `/stats`
and `/audit`.

## Testing

```bash
source venv/bin/activate
pytest -q                      # 230 tests
pytest -q -m "not slow"        # skip ML training tests
pytest --cov=app               # with pytest-cov installed
```

The suite is fully offline and deterministic: DNS is mocked, no API keys are
read, and every test runs against a throwaway database and storage tree. It
covers parsing, header and authentication analysis, URL and domain handling, IOC
extraction and validation, the rule engine, the ML pipeline (including a
leakage check), risk scoring and confidence, ATT&CK mapping, the AI fallback
engine, case management, database operations, reporting, all API endpoints, the
security controls (SSRF, path traversal, prompt injection, hostile HTML) and
every dashboard page.

## Screenshots and sample output

A real report generated by the platform is included at
[`docs/sample_incident_report.pdf`](docs/sample_incident_report.pdf): sample 1
investigated end to end, with a case, an AI investigation, analyst notes and a
recorded analyst verdict.

Add your own screenshots here when you publish the repository:

| View | File |
|---|---|
| SOC overview | `docs/images/home.png` |
| Email investigation | `docs/images/investigation.png` |
| Header analysis | `docs/images/headers.png` |
| URL investigation | `docs/images/urls.png` |
| AI investigator | `docs/images/ai.png` |
| ATT&CK mapping | `docs/images/mitre.png` |
| PDF report | `docs/images/report.png` |

## Troubleshooting

| Symptom | Cause and fix |
|---|---|
| Dashboard shows "Cannot reach the PhishGuard API" | The backend is not running. `./scripts/start.sh`, then check `storage/logs/api.log`. |
| `Port 8000 is already in use` | Another process holds the port. `./scripts/stop.sh`, or set `PHISHGUARD_API_PORT`. |
| Upload rejected: "does not look like an RFC 822 email" | The file has no recognisable headers. Export the message as `.eml` from your mail client rather than copying the body. |
| `.msg` upload parses with a warning | Install the optional dependency: `pip install extract-msg`. |
| Domain age shows "unknown" | `python-whois` is not installed, or the registrar returned no creation date. The tool reports unknown rather than guessing. |
| Threat-intel source shows "disabled" | No API key in `.env`, or `PHISHGUARD_ENABLE_EXTERNAL_LOOKUPS=false`. |
| AI investigation says `rule_based_fallback` | Expected without `OPENAI_API_KEY`. The full investigation still runs locally. |
| "No trained model found" | `python -m app.detection.ml_classifier --train` |
| `externally-managed-environment` from pip | Use the virtual environment: `source venv/bin/activate`. |
| Redirect analysis refuses a URL | The SSRF guard blocked a private, reserved or metadata address. This is intended. |

## Limitations

Stated plainly, because a security tool that overstates itself is worse than one
that does less.

- **Authentication results are parsed, not verified.** PhishGuard AI reads the
  SPF/DKIM/DMARC verdicts that the receiving mail server recorded in the headers.
  It does **not** perform cryptographic DKIM verification and does not re-evaluate
  SPF against the connecting IP. Headers can be forged in a sample that never
  passed through a trusted gateway.
- **The ML model is a demonstration model.** It is trained on a labelled
  *synthetic* corpus generated by this repository, because real phishing corpora
  cannot be redistributed here. Its measured scores on a held-out split of that
  corpus sit at or near 1.0, which reflects how separable template-generated
  data is, not detection accuracy on real mail. Retrain on a vetted corpus
  before any operational use; `app/detection/training_data.py` is the only file
  that needs replacing.
- **Attachments are never detonated.** Analysis is metadata, signature and
  archive-structure only. Whether a macro document actually contains a malicious
  macro is not determined.
- **URLs are not visited** unless an analyst explicitly requests redirect
  analysis, and even then content is never rendered or executed.
- **Absence of indicators is not safety.** A targeted, well-crafted email may
  produce a low score. The subtle BEC pattern (plausible sender, passing
  authentication, no links or attachments) is exactly the case where the tool
  has least to work with.
- **No real-time mail integration.** Emails are uploaded manually; there is no
  gateway, Exchange or Graph API connector.
- **No authentication on the services.** Both bind to 127.0.0.1 and are intended
  for a single analyst workstation. Put an authenticating reverse proxy in front
  before exposing them to anyone else.
- **Single-user SQLite.** Fine for a workstation, not for a shared SOC backend.

## Future improvements

- Replace the synthetic corpus with a vetted real-mail corpus and publish the
  measured metrics alongside a confusion matrix per campaign type.
- True DKIM signature verification (`dkimpy`) so authentication can be confirmed
  rather than read.
- Mail-gateway ingestion (IMAP, Microsoft Graph, Google Workspace) for automatic
  triage of a reporting mailbox.
- Sandbox integration (Cuckoo, CAPE, Joe Sandbox) for attachment detonation.
- MISP and TheHive/Cortex integration for IOC sharing and case synchronisation.
- Campaign clustering across cases rather than per-indicator correlation.
- Authentication, RBAC and PostgreSQL for multi-analyst deployment.
- Screenshot capture of phishing pages inside an isolated network namespace.

## Legal and ethical use

PhishGuard AI is **defensive security tooling**. It analyses emails you are
authorised to investigate, performs no containment, and provides no capability
for sending phishing email or attacking infrastructure. Use it only on messages
belonging to your own organisation or where you have explicit authorisation.
Handle uploaded emails as evidence: they may contain personal data, and
`storage/` is created with restrictive permissions for that reason.


Built for an L1 SOC analyst portfolio. The design decisions, methodology and
measured results are written up in
[docs/PROJECT_REPORT.md](docs/PROJECT_REPORT.md).
