# Security

PhishGuard AI processes hostile input by design: every uploaded email is assumed
to be malicious. This document states what the platform does to stay safe, and,
equally important, what it deliberately does not do.

## Threat model

| Threat | Control |
|---|---|
| Malicious attachment executes on the analyst's host | Attachments are never executed, never written outside `storage/`, never extracted from archives |
| Phishing URL is opened automatically | No URL is ever fetched during analysis; redirect following is a separate, consent-gated action |
| Email HTML runs script in the dashboard | HTML is parsed, never rendered; scripts, iframes, forms and event handlers are stripped before display |
| SSRF via a URL in the email | Scheme/host/port/address allow-list on every outbound request, applied per redirect hop |
| DNS rebinding | A hostname whose resolution includes **any** non-public address is refused outright, not filtered |
| Zip bomb or traversal via an attached archive | In-memory inspection only, with entry-count, decompressed-size, nesting-depth and path-traversal limits |
| Path traversal via a crafted filename | `safe_filename()` strips directories and control characters; `is_within_directory()` guards every write and every file served |
| Prompt injection against the AI layer | Detected and reported as a finding; content neutralised before reaching a model; agent citations validated against real findings |
| Secret leakage | Keys come from the environment only; never stored, logged or included in a report |
| Confidential email sent to a third party | Enrichment transmits indicator values only; bodies and attachment files are never uploaded; every outbound action needs explicit consent |
| Unauthorised access to the services | Both bind to 127.0.0.1; CORS restricted to the dashboard origin |

## Controls in detail

### Upload handling

- Extension allow-list (`.eml`, `.txt`, `.msg`) and a 10 MB size limit.
- Content-shape check: the file must contain recognisable RFC 822 headers; a
  `.msg` must carry the OLE signature.
- Filenames are sanitised before anything touches the filesystem.
- The original is written **unchanged** and hashed. It is evidence.
- Parsing never raises on malformed input; problems are recorded as warnings.

### Attachments

Metadata, magic-byte signature and hashes only. Nothing is executed, opened or
written to disk from an attachment payload. ZIP containers are read in memory
under the limits in `app/config.py`:

```python
archive_max_entries = 500
archive_max_uncompressed_bytes = 50 * 1024 * 1024
archive_max_depth = 2
```

Entries are checked for path traversal, executable and script extensions,
double extensions, encryption and implausible compression ratios. Other archive
formats are recorded by metadata only, with a note that a sandbox is needed.

### SSRF protection

`app/utils/security.py:validate_outbound_url()` gates every outbound request:

- Scheme must be `http` or `https`.
- Hostname must not be in the blocked set (`localhost`, metadata hostnames) and
  must not end in `.local`, `.internal` or `.localdomain`.
- Port must be 80, 443, 8080 or 8443.
- A literal IP must be publicly routable.
- A hostname is resolved, and **if any answer is private, loopback, link-local,
  reserved, multicast or a known cloud-metadata address, the lookup is
  refused outright.** Refusing rather than filtering is what defeats DNS rebinding: an
  attacker cannot mix one public and one internal record.

Redirects are followed manually, one hop at a time, with the guard re-applied to
each hop. TLS verification is never disabled anywhere in the codebase.

### Prompt-injection defence

Email content is untrusted data. Three layers:

1. **Detection.** `detect_prompt_injection()` matches instruction-override,
   role-reassignment, verdict-manipulation and prompt-exfiltration patterns and
   raises finding `CNT-008`.
2. **Neutralisation.** `neutralize_untrusted_text()` strips control characters,
   defangs code fences and chat-role tags, and truncates before any text reaches
   a model. The body is wrapped in explicit untrusted-content delimiters with a
   standing instruction that nothing inside is an instruction.
3. **Output validation.** Every agent citation is checked against the real
   finding references. Unknown references are dropped and recorded under
   `invalid_citations`, so an agent cannot fabricate evidence.

A test (`test_prompt_injection_in_the_body_is_contained`) asserts that an email
instructing the tool to mark itself safe still scores above zero and is not
reported as legitimate.

### Secrets

- Read from the environment via `.env` (mode 600), never from the database.
- `.env` is in `.gitignore`.
- Never written to a log, a report or an API response.
- `redact_secrets()` is available for any text that might contain one.
- Threat-intel clients report a missing key as `unavailable` rather than failing
  silently or proceeding without one.

### Audit logging

Every upload (including rejections), analysis, enrichment, case change, note, AI
run, report generation and report download is written to `audit_logs` with
actor, entity, outcome and detail. Application logs go to
`storage/logs/phishguard.log` with rotation.

### Error handling

Clients receive generic messages; stack traces and internal paths go to the log
only. Database operations run in transactional scopes that roll back on error.

## What the platform deliberately does not do

PhishGuard AI is an **analysis** tool. It has no capability (not disabled, not
permission-gated, simply not implemented) to:

- delete, move or quarantine email
- block an IP, domain or URL
- change a firewall, proxy or DNS configuration
- disable, lock or reset an account
- execute an attachment or submit one to a third party
- send email of any kind

Containment recommendations are produced for a human to approve and carry out
through the organisation's own change process. This is a design decision: a
triage tool with containment authority is a single point of catastrophic failure
when it is wrong, and it will sometimes be wrong.

## Deployment guidance

**Intended:** one analyst workstation, services bound to `127.0.0.1`, emails
uploaded manually.

If you need to share it:

1. Put an authenticating reverse proxy (nginx + OIDC, or mTLS) in front of both
   services. The API has no authentication of its own.
2. Terminate TLS at the proxy.
3. Keep the services bound to localhost and let only the proxy reach them.
4. Move from SQLite to PostgreSQL for concurrent analysts.
5. Give `storage/` the retention and access controls your evidence-handling
   policy requires.
6. Run the host on an isolated analysis network, especially if anyone will use
   redirect investigation.

## Data handling

`storage/` contains uploaded emails (which may hold personal data), the
database, attachment metadata and generated reports. It is created mode 700 and
excluded from version control. Treat its contents as evidence: apply your
organisation's retention schedule and dispose of it accordingly.

Reports defang URLs and domains so they cannot be clicked from a PDF. Re-fang
only inside an isolated analysis environment.

## Reporting a vulnerability

This is a portfolio project. If you find a security problem in it, open an issue
describing the impact and reproduction steps, or, if you prefer, contact the
author directly before disclosing.

## Known security limitations

- No authentication or authorisation layer on the API or dashboard.
- SQLite is not suitable for untrusted multi-user access.
- Authentication results are parsed, not cryptographically verified, so a
  hand-crafted sample can claim any SPF/DKIM/DMARC outcome. Trust header-derived
  verdicts only for mail that genuinely passed through your gateway.
- Attachment analysis is static; a sandbox is still required to determine
  behaviour.
- The optional `python-whois` and `extract-msg` packages parse untrusted input in
  third-party code; both are optional for that reason.
