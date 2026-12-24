# Architecture

## Overview

PhishGuard AI is a three-tier application on a single host:

```
  Streamlit dashboard (127.0.0.1:8501)
            |  HTTP/JSON
  FastAPI backend (127.0.0.1:8000)
            |
  app/pipeline.py  -- the single orchestration point
            |
  analysis modules ----> SQLAlchemy ----> SQLite (storage/phishguard.db)
            |
  storage/uploaded_emails (originals, preserved)
  storage/reports          (PDF / JSON / CSV)
```

The dashboard holds no business logic: it calls the same API an analyst could
call from a script, so the UI can never behave differently from the API.

All sequencing of an investigation happens in `app/pipeline.py`. The API
routes, the dashboard and the tests all go through it, which is what keeps the
three entry points consistent.

## Package layout

| Package | Responsibility |
|---|---|
| `app/config.py` | Settings, capability flags, severity bands. Secrets come from the environment only. |
| `app/utils/` | Security primitives (SSRF guard, safe filenames, hashing, prompt-injection defence), validators, logging, timestamps. |
| `app/database/` | ORM models (14 tables), engine/session management, repository layer. |
| `app/email_analysis/` | Parsing, header analysis, sender analysis, authentication, attachments, HTML. |
| `app/url_analysis/` | URL extraction, static analysis, domain analysis, redirects, typosquatting. |
| `app/detection/` | Content rules, feature engineering, ML classifier, risk scoring, confidence. |
| `app/ioc/` | IOC extraction, validation and correlation. |
| `app/threat_intel/` | Four optional clients plus the enrichment orchestrator. |
| `app/ai/` | LangGraph workflow, local fallback engine, six agents, prompts. |
| `app/mitre/` | Bundled ATT&CK subset and the mapping engine. |
| `app/reporting/` | Canonical report payload, PDF/JSON/CSV writers, response recommendations. |
| `app/api/` | FastAPI routes and Pydantic schemas. |
| `dashboard/` | Streamlit UI: `Home.py`, eight pages, shared API client and UI components. |

## Analysis data flow

```
raw bytes
   |
   +-- validate_upload()            size, extension, RFC 822 shape
   +-- sha256 / md5                 evidence identifiers
   +-- parse_email_bytes()          ParsedEmail (headers, bodies, attachments)
   |
   +-- analyze_headers()            \
   +-- analyze_sender()              |
   +-- analyze_authentication()      |  each returns
   +-- analyze_html()                +-- {"observations": {...},
   +-- analyze_attachments()         |    "findings": [...]}
   +-- analyze_urls()                |
   +-- analyze_content()            /
   |
   +-- assign_finding_refs()        F-001, F-002, ... (stable, cited by agents)
   |
   +-- extract_iocs()               observables with source + confidence
   +-- correlate_with_history()     overlap with earlier cases
   |
   +-- ml_classifier.predict()      probability (capped contribution)
   |
   +-- score_findings()             risk score + breakdown + confidence
   +-- map_findings_to_attack()     techniques, only where evidence supports them
   |
   +-- persist via repository
   |
   +-- build_case_evidence()        the evidence pack
   +-- ai_graph.investigate()       six agents, LLM or local
   +-- build_report_payload()       one payload, three writers
```

### The finding contract

Every analysis module returns findings in the same shape:

```python
{
    "rule_id": "AUTH-006",          # stable rule identifier
    "category": "authentication",   # drives scoring weight and agent routing
    "title": "...",                 # one line, shown in the UI and report
    "description": "...",           # why this matters, in plain language
    "evidence": "...",              # what was actually observed
    "severity_hint": "Critical",    # per-finding, not the email's severity
    "weight": 22,                   # raw contribution before weighting
    "evidence_status": "confirmed", # confirmed | suspicious | unverified
    "source_engine": "rules",       # rules | threat_intel
}
```

`assign_finding_refs()` then adds `finding_ref` (`F-001`…). That reference is
what the scoring breakdown, the ATT&CK mappings, the IOC correlation and the AI
agents all cite, so any statement in the output can be traced back to the
observation that produced it.

## Risk scoring model

Implemented in `app/detection/risk_scoring.py`.

1. Findings are grouped by category.
2. Within a category, findings are sorted by weight and each subsequent finding
   is multiplied by `CATEGORY_DECAY ** index` (0.6), so repeating the same kind
   of evidence yields diminishing returns.
3. The category total is multiplied by its weight (authentication 1.20, threat
   intel 1.30, content 0.75, …) and capped at `CATEGORY_CAP` (35 points).
4. The ML probability adds at most `ML_MAX_POINTS` (12), and only above p=0.5.
5. The total is clamped to 0–100 and mapped to a severity band.
6. Two guard rails then apply:
   - Critical requires at least three independent evidence categories.
   - If no finding rests on strong confirmed evidence, severity is capped at
     Medium.
7. The verdict is derived from the score **and** the confidence: a high score
   built on weak evidence reports as *Suspicious*, not *Likely Phishing*.

Confidence (`app/detection/confidence_engine.py`) is computed independently from
evidence quality (`confirmed` 1.0, `suspicious` 0.6, `unverified` 0.25) and
category independence, with diminishing contributions from corroborating
categories, then adjusted for whether authentication results, threat intel and
an ML score were available. Data gaps are recorded explicitly.

## AI subsystem

```
build_case_evidence()
   |
   +-- neutralize_untrusted_text()   defang delimiters, strip control chars, truncate
   +-- detect_prompt_injection()     recorded as a finding and flagged in the pack
   |
   v
evidence pack { email, findings, urls, authentication, risk, mitre, iocs, threat_intel }
   |
   +-- consent? + OPENAI_API_KEY? + langgraph installed?
   |        |                                   |
   |       yes                                  no
   |        v                                   v
   |   LangGraph StateGraph              fallback_engine.run_investigation()
   |   (one node per agent)              (same six agents, deterministic)
   |        |                                   |
   +--------+------------- validate_citations() +
                                 |
                      agent outputs, hypotheses, recommendations
```

Both engines produce the identical output structure, so the UI, the report and
the tests do not care which ran. Three invariants hold in either path:

- **Findings are produced locally.** The model explains evidence; it never
  creates it.
- **Citations are validated.** A reference that matches no finding is dropped and
  recorded under `invalid_citations`.
- **Hypotheses are labelled.** Interpretation is separated from observation in
  the data structure, not just in prose.

If any LLM call fails, that agent falls back to its local implementation and the
error is recorded rather than the investigation failing.

## Database schema

14 tables, SQLite with foreign keys and WAL enabled.

```
investigations ──┬── analyst_notes
                 ├── ai_investigations
                 └── generated_reports
       │
       └── email_id ──> emails ──┬── email_headers
                                 ├── attachments
                                 ├── extracted_urls
                                 ├── ioc_indicators
                                 ├── phishing_findings
                                 ├── risk_assessments
                                 ├── mitre_mappings
                                 └── threat_intel_results
audit_logs (standalone, append-only)
```

Design notes:

- `emails.sha256` is indexed and used for duplicate detection.
- `phishing_findings` has a unique constraint on `(email_id, finding_ref)`.
- `ioc_indicators` has a unique constraint on `(email_id, ioc_type, value)`.
- `mitre_mappings` has a unique constraint on `(email_id, technique_id)`.
- Risk assessments are **append-only**: re-analysis or enrichment adds a new row,
  so the assessment history is preserved.
- Repository reads use `populate_existing=True` so a read after a write in the
  same session returns fresh collections rather than the identity map's stale
  ones.
- No secret is ever stored. API keys live in the environment.

## Security architecture

| Control | Implementation |
|---|---|
| Upload validation | Extension, size and content-shape checks before anything is written |
| Path traversal | `safe_filename()` plus `is_within_directory()` on every write |
| Attachment handling | Metadata only; never executed, never extracted to disk |
| Archive inspection | In-memory ZIP only, with entry-count, decompressed-size, nesting-depth and traversal limits |
| HTML handling | Parsed, never rendered; scripts, iframes, forms and event handlers stripped before display |
| SSRF | Scheme, hostname, port and resolved-address allow-list; **any** non-public answer rejects the lookup, which is what blocks DNS rebinding |
| Redirects | Followed one hop at a time with re-validation per hop; TLS verification never disabled |
| Rate limiting | Per-source sliding window on all outbound lookups |
| Prompt injection | Detected, reported as a finding, neutralised before reaching a model; citations validated |
| Secrets | Environment only; never persisted, logged or included in reports |
| Error handling | Generic messages to the client, detail to the log |
| Audit | Every upload, analysis, enrichment, case change, AI run and report action |
| Network exposure | Both services bind to 127.0.0.1; CORS restricted to the dashboard origin |

## Extension points

| To add | Change |
|---|---|
| A detection rule | Add to the relevant analyser; return the standard finding shape. The scoring engine needs no change. |
| An ATT&CK mapping | Add the rule ID to `RULE_TO_TECHNIQUE` in `app/mitre/attack_mapping.py`. |
| A threat-intel source | Write a client returning `TIResult`, wire it into `enrichment.enrich_iocs()`. |
| A real training corpus | Replace `app/detection/training_data.py:generate_corpus()` with a loader yielding `{"raw": bytes, "label": 0|1}`. Nothing else changes. |
| A report section | Add it to `build_report_payload()`; the PDF/JSON/CSV writers all read that one payload. |
| An AI agent | Add a module with `NAME`, `ROLE`, `PROMPT` and `run_fallback()`, then add it to `AGENT_SEQUENCE`. |

## Testing architecture

230 tests across 11 modules. Every test uses a throwaway database and storage
tree, DNS is mocked, and no API key is read, so the suite is deterministic and
runs with no network.

| Module | Covers |
|---|---|
| `test_email_parser.py` | Parsing, hashing, attachment metadata, upload validation |
| `test_headers.py` | Header analysis, sender analysis, SPF/DKIM/DMARC, alignment |
| `test_urls.py` | Extraction, static indicators, typosquatting, domain handling |
| `test_iocs.py` | Extraction, validation, enrichability rules, correlation |
| `test_detection.py` | Content rules, HTML analysis, attachments, archives |
| `test_ml.py` | Features, corpus safety, pipeline, leakage, measured metrics |
| `test_risk_scoring.py` | Scoring, caps, guard rails, confidence, ATT&CK mapping |
| `test_security.py` | SSRF, DNS rebinding, traversal, prompt injection, hostile HTML, consent gates |
| `test_ai_engine.py` | Agents, citation validation, fallback, injection containment |
| `test_database.py` | Schema, indexes, repository, case lifecycle, audit |
| `test_api.py` | Every endpoint, the full flow, error paths |
| `test_reporting.py` | Payload sections, PDF/JSON/CSV writers, recommendations |
| `test_dashboard.py` | Every Streamlit page renders without exceptions |
