# PhishGuard AI: project report

**AI-powered phishing email investigation and SOC triage platform**

Author: Umar Farooq · Target role: L1 SOC Analyst · Repository: `phishguard-ai`


## 1. Abstract

PhishGuard AI is a defensive security application that performs the mechanical
part of tier-1 phishing triage (parsing, header and authentication analysis,
static URL and attachment assessment, IOC extraction, risk scoring, MITRE ATT&CK
mapping and incident reporting) while leaving the verdict to a human analyst.

The engineering emphasis is on **traceability and restraint** rather than on
raw detection volume: every point of risk the system assigns
can be traced to a named observation, missing data is reported as unknown rather
than inferred, and nothing leaves the analyst's host without an explicit,
per-request decision to allow it.

The implementation is 10,952 lines of application code across 58 modules, with
230 automated tests covering parsing, detection, scoring, the AI layer, the API,
reporting and the security controls. It runs on a single Kali Linux VM with no
GPU, no commercial tooling and no network access required.


## 2. Problem statement

Phishing is the dominant initial-access vector, and the first analyst to see a
reported email is usually the most junior person in the SOC. The triage itself is
mechanical (read the headers, check what the gateway recorded for SPF, DKIM and
DMARC, find where the links actually go, hash the attachments, pull out the IOCs)
but it is spread across half a dozen tools and done under queue pressure.

Two failure modes follow. A rushed "looks fine" closes a live incident. A rushed
"escalate" burns L2 time on a newsletter. In both cases the reasoning rarely
survives into the ticket, so the next analyst to see a similar email starts from
nothing.

Existing options sit at two extremes. Commercial platforms do this well but are
closed and expensive. Open-source scripts do one piece each and leave the analyst
to stitch the output together. Neither produces a defensible written assessment
at the end.

### Objectives

1. Accept a `.eml` file and produce a complete, evidence-backed assessment.
2. Make every risk point traceable to a specific observation.
3. Never fabricate: report unknown as unknown.
4. Keep the analyst in the decision seat; perform no containment.
5. Treat email content as hostile input at every layer, including the AI layer.
6. Run entirely offline, with every external lookup opt-in.
7. Produce an incident report an L2 analyst can act on.


## 3. Design methodology

### 3.1 Three constraints on what the tool may claim

Three constraints shaped the architecture more than any feature did.

**Constraint 1: parsing is not verification.** The application reads SPF, DKIM
and DMARC verdicts that the receiving mail server wrote into the headers. It does
not verify a DKIM signature cryptographically and does not re-evaluate SPF
against the connecting IP. Every place that reports authentication says so:
the module docstring, the API response, the dashboard panel and the PDF section.
An email with no `Authentication-Results` header is reported as `unknown`, never
as failed, and the corresponding findings carry `evidence_status: unverified`
with a weight of 3–5 out of 100.

**Constraint 2: absence of data is a gap, not a finding against the email.**
Missing headers, no WHOIS record, no threat-intel lookup: each is recorded as a
data gap that *reduces confidence*, rather than as evidence of malice. This is
why confidence is a separate axis from severity (§3.3).

**Constraint 3: the model explains, it does not decide.** The AI agents receive
an evidence pack that was produced entirely by deterministic code. They cannot
add findings, and any finding reference they cite that does not exist is stripped
and recorded as an invalid citation.

### 3.2 The finding as the unit of evidence

Every analysis module emits findings in one shape, and `assign_finding_refs()`
gives each a stable reference (`F-001`, `F-002`, …):

```python
{"rule_id": "AUTH-006", "category": "authentication",
 "title": "DMARC recorded as fail by the receiving mail server",
 "description": "…why this matters…", "evidence": "…what was observed…",
 "severity_hint": "Critical", "weight": 22,
 "evidence_status": "confirmed", "source_engine": "rules"}
```

That reference is then cited by the score breakdown, the ATT&CK mappings, the IOC
correlation and every AI agent. The result is that any statement anywhere in the
output can be walked back to the observation that produced it. That is the
difference between a tool an analyst can defend in a post-incident review and one
they cannot.

78 rules are implemented across 11 families:

| Family | Count | Covers |
|---|---|---|
| `URL-*` | 21 | IP-literal hosts, `@` trick, shorteners, punycode, lookalikes, brand-in-subdomain, open redirects, link-text mismatch, risky TLDs, free hosting, direct payload links |
| `ATT-*` | 10 | Double extensions, executables, scripts, macro documents, encrypted archives, signature/MIME mismatch, archive contents, YARA |
| `AUTH-*` | 9 | SPF/DKIM/DMARC outcomes and alignment, plus the unknown cases |
| `CNT-*` | 9 | Urgency, threats, credential harvesting, financial redirection, secrecy, generic greetings, attachment lures, prompt injection |
| `SND-*` | 8 | Reply-To mismatch, display-name impersonation, freemail-as-corporate, lookalike sender, embedded address |
| `HDR-*` | 7 | Missing headers, Received chain, Message-ID mismatch, Return-Path mismatch, bulk mailers |
| `HTML-*` | 7 | Scripts, forms, password inputs, iframes, hidden content, tracking pixels, event handlers |
| `DOM-*`, `RED-*`, `TI-*`, `IOC-*` | 7 | Domain age, redirect chains, threat-intel verdicts, campaign correlation |

### 3.3 Separating severity from confidence

Most scoring systems collapse "how bad is this" and "how sure are we" into one
number, which is how a tool ends up reporting Critical on three weak heuristics.
PhishGuard AI computes them separately:

- **Severity** comes from weighted findings (0 to 100, mapped to five bands).
- **Confidence** comes from evidence *quality*: `confirmed` 1.0, `suspicious`
  0.6, `unverified` 0.25, multiplied by category independence, with diminishing
  returns across corroborating categories, then adjusted for whether
  authentication results, threat intel and an ML score were available.

Two guard rails then constrain escalation:

1. Critical requires corroboration from at least three independent evidence
   categories.
2. If no finding rests on strong confirmed evidence, severity is capped at
   Medium.

And the verdict depends on both: a high score built on weak evidence reports as
*Suspicious*, not *Likely Phishing*.

### 3.4 Diminishing returns and caps

Within a category, each additional finding is multiplied by `0.6 ** index`, and
each category is capped at 35 points. Without this, eight content heuristics
would saturate the score on language alone. The ML probability adds at most 12 of
100 points, and only above p = 0.5.

### 3.5 Consent as an architectural property

Three things touch the network: threat-intel enrichment, WHOIS/DNS lookups and
redirect following. Each is gated twice, by a master switch in configuration and an
explicit `consent: true` on the individual request, and consent is never
remembered between requests. Email bodies and attachment files are never
transmitted anywhere; only indicator values are.

The same applies to the AI layer: without `consent_to_send_to_ai`, the local
engine runs and nothing leaves the host.


## 4. Implementation

### 4.1 Stack

Python 3.11+, FastAPI and Uvicorn for the backend, Streamlit with Plotly for the
dashboard, SQLAlchemy 2.0 over SQLite, scikit-learn for classification, ReportLab
for PDF generation, LangGraph with a local fallback for the agent layer, Pytest
for the suite. Everything required is open source and pinned.

### 4.2 Scale

| | |
|---|---|
| Application code | 10,952 lines across 58 modules (plus package inits) |
| Total Python (incl. tests, scripts, dashboard) | 14,863 lines, 100 files |
| API endpoints | 34 |
| Database tables | 14 |
| Detection rules | 78 across 11 families |
| ATT&CK techniques bundled | 21 |
| Dashboard pages | 9 |
| Automated tests | 230 |

### 4.3 Pipeline

All sequencing of an investigation happens in `app/pipeline.py`, and the API,
the dashboard and the tests all go through it. The chain runs in this order:

```
validate -> store -> parse
  -> header / sender / authentication / HTML / attachment / URL / content analysis
  -> assign finding references -> extract and correlate IOCs
  -> ML prediction -> risk scoring -> ATT&CK mapping -> persist
  -> (optional) threat-intel enrichment -> (optional) AI investigation -> report
```

### 4.4 The AI layer

Six agents (email content, headers, URLs, threat intel, ATT&CK and reporting),
each with a local deterministic implementation and an LLM prompt. When an OpenAI
key is present, LangGraph sequences them as a state graph; otherwise the local
engine runs the same six in order. Both produce an identical output structure, so
nothing downstream needs to know which ran. If an individual LLM call fails, that
agent falls back locally and the error is recorded rather than the investigation
failing.

The invariants hold in both paths: findings are produced locally, citations are
validated, hypotheses are labelled as hypotheses.

### 4.5 Prompt-injection handling

Phishing email is exactly the content most likely to contain an attack on AI
triage tooling, so this was treated as a first-class threat rather than an
afterthought. Detection raises finding `CNT-008`; neutralisation strips control
characters, defangs code fences and chat-role tags and truncates before any text
reaches a model; output validation drops any citation that matches no real
finding.

### 4.6 Machine learning

A scikit-learn pipeline combines 27 engineered features (URL counts, attachment
flags, header mismatches, keyword counts, HTML structure) with a TF-IDF view of
the text, inside a single `Pipeline` so the vectoriser is fitted on the training
split only. Training and inference share one feature-extraction code path, so
features cannot drift between them.

The corpus is **synthetic and labelled as such**, because public phishing corpora cannot
be redistributed in a repository and must not be fetched automatically from a SOC
workstation. §5.2 reports what that means for the measured numbers.


## 5. Testing and results

### 5.1 Test suite

230 tests, fully offline and deterministic: DNS is mocked, no API key is read,
and every test runs against a throwaway database and storage tree.

| Module | Tests | Focus |
|---|---|---|
| `test_security.py` | 45 | SSRF, DNS rebinding, traversal, prompt injection, hostile HTML, consent gates |
| `test_urls.py` | 24 | Extraction, 21 static indicators, typosquatting, offline domain handling |
| `test_ai_engine.py` | 19 | Agent behaviour, citation validation, fallback, injection containment |
| `test_api.py` | 18 | All endpoints, the full flow, error paths |
| `test_risk_scoring.py` | 17 | Scoring, caps, guard rails, confidence, ATT&CK mapping |
| `test_database.py` | 16 | Schema, indexes, repository, case lifecycle, audit |
| `test_email_parser.py` | 15 | Parsing, hashing, attachment metadata, upload validation |
| `test_detection.py` | 15 | Content rules, HTML, attachments, archives |
| `test_reporting.py` | 13 | Payload sections, PDF/JSON/CSV, recommendations |
| `test_ml.py` | 13 | Features, corpus safety, pipeline, leakage check, measured metrics |
| `test_iocs.py` | 12 | Extraction, validation, enrichability, correlation |
| `test_headers.py` | 12 | Header analysis, SPF/DKIM/DMARC, alignment |
| `test_dashboard.py` | 11 | Every page renders without exception |

Result: **230 passed**, in under 10 seconds.

Several tests assert design constraints rather than mechanics, which is where
they earn their place:

- `test_single_weak_indicator_cannot_be_critical`
- `test_critical_requires_three_independent_categories`
- `test_ml_contribution_is_capped_and_cannot_decide_alone`
- `test_missing_authentication_is_unknown_not_fail`
- `test_agents_report_unknown_rather_than_assuming_clean`
- `test_url_agent_never_claims_to_have_browsed`
- `test_prompt_injection_in_the_body_is_contained`
- `test_every_agent_only_cites_real_findings`
- `test_corpus_uses_only_reserved_infrastructure`

### 5.2 ML results, and what they actually mean

Measured on a held-out stratified 25% split of the synthetic corpus (440 samples,
balanced), with 5-fold cross-validation:

| Model | Accuracy | Precision | Recall | F1 | ROC-AUC | CV F1 |
|---|---|---|---|---|---|---|
| Random Forest | 1.00 | 1.00 | 1.00 | 1.00 | 1.00 | 1.00 ± 0.00 |
| Logistic Regression | 1.00 | 1.00 | 1.00 | 1.00 | 1.00 | 0.993 ± 0.009 |

**These numbers are not a detection-accuracy claim, and reporting them without
that caveat would misrepresent them.** A score of 1.0 here is itself a finding: both
classes are generated from templates written by the same author, so their
vocabulary and structure are learnable almost exactly. I deliberately made the
corpus harder: roughly a quarter of each class is an overlapping hard case
(subtle BEC-style phishing with passing authentication and no links, and genuine
transactional mail containing password-reset and invoice wording, both drawing
from a shared body pool), and the score barely moved. That is the limit
of synthetic data: any generator I write is separable because I wrote both sides.

What the result *does* establish is that the pipeline is correct end to end: a
stratified split with no leakage (asserted by a test that inspects where the
vectoriser is fitted), cross-validation, and a saved model that loads and scores
new input. The metadata file records this interpretation alongside the numbers,
and the PDF report reproduces the disclaimer.

Retraining on real mail requires replacing one function,
`app/detection/training_data.py:generate_corpus()`, with a loader yielding
`{"raw": bytes, "label": 0|1}`. No other code changes.

### 5.3 Sample email results

The five synthetic samples, analysed end to end through the live API:

| Sample | Score | Severity | Verdict | Findings | IOCs | ATT&CK |
|---|---|---|---|---|---|---|
| 1. Suspicious password reset | 100 | Critical | Likely Phishing | 22 | 16 | 7 |
| 2. Fake invoice | 100 | Critical | Likely Phishing | 10 | 12 | 6 |
| 3. Account verification | 100 | Critical | Likely Phishing | 16 | 17 | 5 |
| 4. Legitimate business | 13 | Informational | Likely Legitimate | 2 | 9 | 0 |
| 5. Internal IT notification | 13 | Informational | Likely Legitimate | 2 | 4 | 0 |

All three phishing samples saturate at 100, which is correct for deliberately
blatant examples but says nothing about discrimination. I therefore constructed
six borderline cases specifically to test whether the scoring engine is
degenerate:

| Case | Score | Severity | Verdict |
|---|---|---|---|
| A. Clean internal notice, authentication passes | 3 | Informational | Likely Legitimate |
| B. Genuine password-change notification | 15 | Informational | Likely Legitimate |
| C. Subtle BEC, plausible sender, auth passes, Reply-To mismatch | 32 | Low | Low Risk |
| D. Urgency language only, no links or attachments | 16 | Informational | Likely Legitimate |
| E. SPF fail only, benign newsletter body | 29 | Low | Low Risk |
| F. Lookalike domain plus credential-harvesting link | 85 | Critical | Likely Phishing |

Two results matter here. **Case B** is the false-positive trap: a legitimate
security notification containing "password", "reset" and a login link scores 15,
because the authentication findings that would push it up are absent and the
content rules alone carry low weight. **Case E** is the single-indicator trap: an
SPF failure on its own, which mail forwarding routinely causes, reaches only
Low Risk, because the guard rail in §3.3 refuses to escalate without
corroboration.

**Case C is where the system is weakest.** A well-crafted BEC email with passing
authentication, no links and no attachments scores 32 and would be shown to an
analyst as Low Risk. That is what the available evidence supports, and inflating
it would mean inventing signal. It is also precisely the case where a tool helps
least and the analyst's judgement matters most, which is why the design keeps
the analyst in the decision seat rather than automating it.

### 5.4 Security control verification

| Control | Verified by |
|---|---|
| SSRF | 18 parametrised cases: localhost, all RFC 1918 ranges, IPv6 loopback, link-local, AWS/GCP/Alibaba/Oracle metadata, internal TLDs, non-HTTP schemes, unusual ports |
| DNS rebinding | A mocked resolver returning one public and one loopback answer; the lookup is refused outright |
| Path traversal | Filenames with `../`, `..\`, absolute paths, null bytes; plus `is_within_directory()` on every write |
| Prompt injection | Five injection patterns detected; an end-to-end test asserts an email instructing the tool to mark itself safe still scores above zero and is not reported as legitimate |
| Hostile HTML | Script, iframe, form, password input and tracking pixel all raise findings and are stripped from the sanitised output |
| Archive safety | Zip-bomb ratios, traversal entries, encrypted entries, corrupt archives |
| Consent gates | Every outbound path asserted to make no request without consent |
| Citation validation | Fabricated references dropped and recorded |

### 5.5 Performance

On the development VM (2 cores, no GPU), the full offline analysis chain
(parsing, seven analysers, IOC extraction, ML inference, scoring and ATT&CK
mapping) runs in a median of **52 ms per email** (mean 133 ms; the first run is
slower because the model loads). PDF generation takes roughly 0.5 s for a
10-page report. Training the demonstration model on 440 samples takes about 3
seconds.


## 6. Deployment

```bash
./scripts/setup.sh      # eight steps, prints a capability report
./scripts/start.sh      # API on 8000, dashboard on 8501, both on 127.0.0.1
./scripts/health_check.sh
./scripts/stop.sh
```

Verified on a clean environment: health checks pass, all 230 tests pass, all nine
dashboard pages render, and the full workflow (upload, analyse, case, AI
investigation, notes, analyst verdict, PDF/JSON/CSV report) completes through
the live API.


## 7. Limitations

Stated plainly, because a security tool that overstates itself is worse than one
that does less.

1. **Authentication is parsed, not verified.** A hand-crafted sample can claim
   any SPF/DKIM/DMARC outcome. Header-derived verdicts are trustworthy only for
   mail that genuinely passed through your gateway.
2. **The ML model is a demonstration model** trained on synthetic data; see §5.2.
3. **Attachments are never detonated.** Whether a macro document contains a
   malicious macro is not determined.
4. **URLs are not visited** unless explicitly requested, and content is never
   rendered.
5. **Low scores are not safety.** Case C in §5.3 is the worked example.
6. **No mail-system integration.** Emails are uploaded manually.
7. **No authentication on the services**, and SQLite is single-user. This is a
   workstation tool.
8. **The ATT&CK subset is partial.** It covers 21 phishing-relevant techniques,
   not the full matrix.


## 8. Future work

- Replace the synthetic corpus with vetted real mail and publish measured metrics
  with a per-campaign confusion matrix.
- True DKIM verification with `dkimpy`, so authentication can be confirmed rather
  than read.
- Mail-gateway ingestion (IMAP, Microsoft Graph, Google Workspace) for automatic
  triage of a reporting mailbox.
- Sandbox integration for attachment detonation.
- MISP and TheHive/Cortex integration.
- Campaign clustering across cases rather than per-indicator correlation.
- Authentication, RBAC and PostgreSQL for multi-analyst use.


## 9. What I took from building it

The hardest problems were not technical. Deciding what the tool should *refuse*
to say took longer than implementing the analysis.

Three decisions stand out. Separating confidence from severity (§3.3) came from
noticing that my first scoring draft reported Critical on three content
heuristics with no corroboration: technically a high score, operationally a
false positive that would burn L2 time. Capping the ML contribution at 12 points
came from the same instinct: a model I could not validate against real data must
not be able to decide an incident. And reporting the ML result as 1.0 *with the
explanation of why that number is meaningless* (§5.2) was more useful than
massaging the dataset until the number looked plausible. A fabricated-looking
metric and a real one are indistinguishable to a reader, so the interpretation is
the part that carries the information.

The prompt-injection work shifted how I think about AI in security tooling. The
input to a phishing triage tool is, by definition, written by an attacker. Any
LLM that reads it is reading attacker-controlled text, so the defence has to be
structural: neutralise the input, validate the output, and make sure the
evidence itself was produced by code the attacker cannot influence.

The constraint I would keep in any future version is that the tool performs no
containment. It will sometimes be wrong, and a triage tool with blocking
authority is a single point of catastrophic failure when that happens.


## Appendix A: ATT&CK techniques

T1566 (Phishing) · T1566.001 (Spearphishing Attachment) · T1566.002
(Spearphishing Link) · T1566.003 (Spearphishing via Service) · T1566.004
(Spearphishing Voice) · T1534 (Internal Spearphishing) · T1598 / T1598.001 /
T1598.002 / T1598.003 (Phishing for Information) · T1656 (Impersonation) ·
T1036 (Masquerading) · T1036.007 (Double File Extension) · T1204.001 (User
Execution: Malicious Link) · T1204.002 (User Execution: Malicious File) · T1137
(Office Application Startup) · T1027 (Obfuscated Files or Information) ·
T1027.013 (Encrypted/Encoded File) · T1557 (Adversary-in-the-Middle) ·
T1583.001 (Acquire Infrastructure: Domains) · T1585.002 (Establish Accounts:
Email Accounts)

## Appendix B: Repository layout

See [ARCHITECTURE.md](ARCHITECTURE.md).

## Appendix C: References

- MITRE ATT&CK Enterprise Matrix, <https://attack.mitre.org/>
- RFC 5321/5322 (SMTP, Internet Message Format)
- RFC 7208 (SPF), RFC 6376 (DKIM), RFC 7489 (DMARC)
- RFC 2606 (reserved example domains), RFC 5737 (documentation IP ranges)
- OWASP SSRF Prevention Cheat Sheet
- NIST SP 800-61r2, Computer Security Incident Handling Guide
