# API documentation

Base URL `http://127.0.0.1:8000` · Interactive docs at `/docs` (Swagger) and
`/redoc`. OpenAPI schema at `/openapi.json`.

There is **no authentication layer**. The API binds to localhost and is intended
for a single analyst workstation. Put an authenticating reverse proxy in front
before anyone else can reach it.

All request and response bodies are JSON unless stated otherwise. Timestamps are
ISO-8601 UTC.


## Conventions

| Status | Meaning |
|---|---|
| 200 | Success |
| 201 | Created (upload, case, report) |
| 400 | Invalid input, or a consent-gated action attempted without consent |
| 404 | Unknown email, case or report |
| 409 | Out of order (e.g. report requested before analysis) |
| 413 | Upload too large |
| 422 | Schema validation failure (Pydantic) |
| 500 | Internal error; detail goes to the log, not the response |


## System

### `GET /health`

Liveness plus a capability report. The dashboard uses this to decide what to
offer.

```json
{
  "status": "ok",
  "version": "1.0.0",
  "database": "ok",
  "capabilities": {
    "virustotal": false, "abuseipdb": false, "urlhaus": true, "phishtank": true,
    "external_lookups_enabled": false, "llm_agents": false, "rule_based_fallback": true
  },
  "ai_engine": {
    "llm_engine_available": false,
    "llm_unavailable_reason": "OPENAI_API_KEY is not configured.",
    "fallback_engine_available": true,
    "default_engine": "rule_based_fallback"
  },
  "ml_model": {"trained": true, "model_type": "random_forest",
               "status": "demonstration_model", "f1": 1.0},
  "timestamp": "2026-12-24T06:47:04Z"
}
```

### `GET /stats`

Dashboard counters and the ten most recent investigations.

### `GET /mitre/techniques`

The bundled ATT&CK subset used for mapping (21 techniques), with the dataset
version and provenance.

### `GET /audit?limit=100`

Audit trail: uploads, analyses, enrichments, case changes, AI runs, report
generation and downloads, including rejected uploads.


## Emails

### `POST /emails/upload`

`multipart/form-data`, field `file`. Accepts `.eml`, `.txt`, `.msg`; 10 MB limit.

The original is stored unchanged and SHA-256 hashed. Re-uploading the same bytes
returns the existing record with `duplicate: true` rather than creating a second
case file.

```bash
curl -F "file=@suspicious.eml" http://127.0.0.1:8000/emails/upload
```

```json
{
  "email": {"email_id": "…", "subject": "…", "from_address": "…",
            "sha256": "…", "analysis_status": "Pending", "…": "…"},
  "duplicate": false,
  "parse_warnings": [],
  "message": "Upload accepted. Call POST /emails/{email_id}/analyze to run the investigation."
}
```

Rejections (400) name the reason: unsupported type, empty file, or no
recognisable RFC 822 headers.

### `GET /emails?limit=50&offset=0`

Email summaries with their latest risk score, severity and verdict.

### `GET /emails/{email_id}`

Full parsed email: metadata, all headers, plain-text body, **sanitised** HTML
(scripts, iframes, forms and event handlers removed), attachment metadata and
extracted URLs with their indicators.

### `POST /emails/{email_id}/analyze?enable_yara=false`

Runs the complete offline analysis chain. Makes no network request.

```json
{
  "email_id": "…",
  "risk": {"risk_score": 100, "severity": "Critical", "confidence": "High",
           "confidence_value": 0.93, "verdict": "Likely Phishing",
           "breakdown": [...], "ml_probability": 0.879, "limitations": [...]},
  "finding_count": 22, "findings": [...],
  "ioc_count": 16, "url_count": 2, "attachment_count": 0,
  "mitre_mappings": [...], "authentication": {...},
  "ml_prediction": {...}, "recommendations": {...},
  "notice": "Automated assessment only. …"
}
```

Re-running replaces the derived artefacts and appends a new risk assessment; the
stored original is never touched.

### `GET /emails/{email_id}/findings?category=url`

Findings with their references, evidence and `evidence_status`.

### `GET /emails/{email_id}/iocs?ioc_type=url`

Extracted indicators with source, confidence, routability and related findings.

### `GET /emails/{email_id}/mitre`

ATT&CK mappings with supporting finding references and confidence.

### `GET /emails/{email_id}/risk`

The most recent risk assessment with its full breakdown. 404 if not analysed.

### `POST /emails/{email_id}/enrich`

**Consent required.**

```json
{"consent": true, "sources": ["urlhaus", "phishtank"], "max_per_type": 10}
```

Queries the selected sources for the enrichable indicators, records the results
with their attribution and lookup time, then re-scores the email. Only indicator
values are transmitted, never the email body or an attachment file.

`consent: false` returns 400 and makes no request.


## Analysis utilities

### `GET /analysis/url?url=…&anchor_text=…`

Static analysis of a single URL string. **Never contacts the URL.**

### `POST /analysis/redirects`

**Consent required.** Follows redirects one hop at a time, re-validating each hop
against the SSRF allow-list. TLS verification is never disabled; content is never
rendered.

```json
{"url": "http://example.com/x", "consent": true, "max_hops": 5}
```

### `POST /analysis/domain`

WHOIS/DNS lookups when `consent` is true, otherwise offline analysis only
(lookalike, punycode, registrable domain). Domain age is reported as `unknown`
when no reliable registration date is available.

### `GET /analysis/model`

The ML model's measured metrics, dataset description, status and disclaimer.

### `POST /analysis/model/train?model_type=random_forest`

Retrains on the labelled synthetic corpus and returns measured metrics from a
held-out stratified split.


## Investigations (case management)

### `POST /investigations`

```json
{"title": "Reported phishing email", "description": "…",
 "priority": "High", "analyst": "umar", "email_id": "…"}
```

Returns the case with a generated ID (`PG-2026-0001`). Title must be at least
3 characters; priority must be Low/Medium/High/Critical.

### `GET /investigations?status=Escalated&limit=100`

### `GET /investigations/{case_id}`

Case with its notes.

### `PATCH /investigations/{case_id}`

Update title, description, priority, status, analyst, or record the analyst
verdict and reason. Valid statuses: New, Under Investigation, Escalated,
Resolved, Closed. Closing sets `closed_at`; reopening clears it. Recording a
verdict also writes a `decision` note automatically.

```json
{"status": "Escalated", "analyst_verdict": "Phishing",
 "analyst_verdict_reason": "DMARC fail plus lookalike sender and credential link."}
```

### `POST /investigations/{case_id}/notes`

```json
{"note": "Confirmed with the recipient by phone.",
 "note_type": "observation", "author": "umar"}
```

`note_type`: observation, decision, override, escalation.

### `POST /investigations/{case_id}/ai-investigation`

```json
{"consent_to_send_to_ai": false}
```

Runs the six-agent workflow. With `false` (or with no API key) the local
rule-based engine runs and nothing leaves the host. Requires the email to have
been analysed first (409 otherwise).

Response includes `engine`, `agent_outputs` (six entries, each with observations,
hypotheses, cited findings and any invalid citations), consolidated hypotheses,
recommendations, `suggested_severity` and prompt-injection status.

### `POST /investigations/{case_id}/ai-question`

```json
{"question": "What were the SPF and DMARC results?", "consent_to_send_to_ai": false}
```

Answered strictly from the evidence pack, with cited findings.

### `GET /investigations/{case_id}/evidence`

The evidence pack the agents receive, for transparency. The neutralised body is
omitted from this view.


## IOCs

### `GET /iocs?email_id=…&ioc_type=…&limit=500`

Indicators with counts of how many are enrichable versus excluded.

### `GET /iocs/export?fmt=csv|json&email_id=…`

Downloadable export. CSV columns: `type, value, defanged_value, source_location,
confidence, public_routable, related_findings, first_observed`.


## Threat intelligence

### `GET /threat-intel/sources`

Which sources are configured, why a source is disabled, and the attribution
string for each.

### `GET /threat-intel/results?email_id=…`

Recorded lookup results with verdict, score, source attribution and timestamp.


## Reports

### `POST /reports/generate`

```json
{"email_id": "…", "case_id": "PG-2026-0001",
 "formats": ["pdf", "json", "csv"], "generated_by": "umar"}
```

Requires the email to have been analysed (409 otherwise). Returns one record per
format, each with a report ID, filename, size, SHA-256 and download URL.

### `GET /reports?limit=100`

### `GET /reports/{report_id}/download`

Returns the file with the correct media type. The path is re-validated against
the report directory before serving, so a tampered database row cannot be used
to read an arbitrary file.


## Consent model

Three actions touch the network, and each is gated independently per request:

| Action | Endpoint | Gate |
|---|---|---|
| Threat-intel enrichment | `POST /emails/{id}/enrich` | `consent: true` + `PHISHGUARD_ENABLE_EXTERNAL_LOOKUPS=true` + a configured source |
| Redirect following | `POST /analysis/redirects` | `consent: true` + master switch |
| WHOIS / DNS | `POST /analysis/domain` | `consent: true` + master switch |
| AI provider | `POST /investigations/{id}/ai-investigation` | `consent_to_send_to_ai: true` + `OPENAI_API_KEY` + langgraph installed |

Consent is never remembered between requests, and no email body or attachment
file is ever transmitted to a third party under any of these.


## Error responses

```json
{"detail": "Threat-intelligence enrichment requires explicit analyst consent (set consent=true). No external request was made."}
```

Internal errors return a generic message; the detail goes to
`storage/logs/phishguard.log`.
