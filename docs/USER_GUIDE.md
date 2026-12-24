# User guide

A walkthrough of a phishing investigation in PhishGuard AI, written for a tier-1
SOC analyst.

## Before you start

```bash
./scripts/start.sh
```

Open <http://127.0.0.1:8501>. The **SOC Overview** shows counters, a severity
chart, a verdict breakdown, recent investigations and a platform-status panel
telling you which integrations are available.

If the dashboard says it cannot reach the API, the backend is not running.


## 1. Upload the email

**Email Investigation > Upload & analyse**

Supported formats:

| Format | Notes |
|---|---|
| `.eml` | Preferred. Export from the mail client with full headers intact. |
| `.txt` | Raw headers plus body. Must contain recognisable headers. |
| `.msg` | Needs the optional `extract-msg` package. Transport headers are not available from `.msg`. |

Upload limit is 10 MB. The original file is written to
`storage/uploaded_emails/` unchanged and SHA-256 hashed. That hash is the
evidence identifier used throughout the case and the report.

**Getting a usable `.eml`:** in Outlook, drag the message to the desktop or use
*File > Save As > Outlook Message Format*, then export to `.eml`; in Thunderbird,
right-click > *Save As*; in Gmail, *Show original > Download Original*. Copying
and pasting the body loses the headers, which is where most of the evidence is.

If the parser reports warnings (missing From header, unparseable date, no body)
they are shown immediately and recorded with the case. A warning is a gap in
the evidence, not a finding against the email.

## 2. Run the analysis

Click **Run full analysis**. This runs entirely offline:

1. Header and Received-chain analysis
2. Sender and display-name analysis
3. SPF/DKIM/DMARC parsing and alignment
4. HTML structure analysis and sanitisation
5. Attachment metadata, signatures and in-memory archive inspection
6. URL extraction and static scoring
7. Content and social-engineering rules
8. IOC extraction and correlation against earlier cases
9. ML classification
10. Risk scoring and ATT&CK mapping

Nothing is fetched, opened or executed.

## 3. Read the results

### Risk score, severity, verdict, confidence

| | Means |
|---|---|
| **Risk score** | 0–100, built from weighted findings |
| **Severity** | Informational / Low / Medium / High / Critical |
| **Verdict** | Likely Legitimate / Low Risk / Suspicious / Likely Phishing |
| **Confidence** | How good the *evidence* is, tracked separately from severity |

A high score with low confidence means the indicators are weak or
uncorroborated. Treat that as "investigate further", not "escalate".

### The score breakdown

The breakdown table names every category, how many findings it contributed, the
category weight and the exact points awarded, with the contributing finding
references. If a number in the score cannot be explained from this table, that is
a bug. Report it.

### Finding labels

| Label | Meaning |
|---|---|
| `confirmed` | Directly observable in the message or its headers |
| `suspicious` | Pattern-based; needs corroboration |
| `unverified` | Information was missing; recorded as a gap, not as proof |

### Why severity is sometimes lower than the score suggests

Two rules hold the tool back deliberately:

- Critical requires corroboration from at least three independent evidence
  categories.
- If no finding rests on strong confirmed evidence, severity is capped at Medium.

So an email that trips several weak content heuristics will not reach Critical on
language alone.

## 4. Drill into the evidence

### Header Analysis

Sender identity, Reply-To and Return-Path, the authentication block, the Received
chain hop by hop, and all headers in a table.

Read the authentication panel carefully. PhishGuard AI reports what the receiving
mail server recorded. **Unknown is not pass and not fail**: it means the header
was absent, which is normal for a message exported before it reached a gateway.

The optional domain check at the bottom performs a live DNS/WHOIS lookup and
needs your consent. It tells you how the domain is configured today; it does not
tell you whether this email passed authentication.

### URL Investigation

Every extracted URL with its registered domain, source location (plain text, HTML
anchor, link attribute), displayed link text and static risk points. URLs are
defanged (`hxxp://`, `[.]`) so they cannot be clicked from the screen.

Select a URL to see each indicator with its explanation.

**Redirect investigation** makes a real outbound request from your host. Use it
only on an isolated analysis network. Each hop is re-validated against the SSRF
allow-list, so a redirect cannot pivot into your internal network, and content is
never rendered or executed.

### IOC Analysis

All indicators with type, source, confidence and related finding references.
Scope to one email or across every investigation. Export as CSV or JSON for your
SIEM or MISP.

Private, reserved and documentation values are shown but marked non-routable and
are excluded from any external lookup.

### Threat Intelligence

Shows which sources are configured. Enrichment requires ticking the consent box;
only indicator *values* are sent, never the email body or an attachment file.
After enrichment the email is re-scored with the new evidence, and the source,
verdict and lookup timestamp are recorded for the report.

With no lookups performed, indicator reputation is **unknown**. The tool says so
explicitly rather than implying the indicators are clean.

### AI Investigator

Open a case first (Email Investigation > Case management).

Six agents run over the evidence pack: email content, headers, URLs, threat
intel, ATT&CK mapping and reporting. Each agent's output shows its observations,
its hypotheses and the finding references it cites. Citations are validated: an
agent that cites a finding which does not exist has that citation stripped and
shown under *invalid citations*.

Without an OpenAI key the local rule-based engine runs and produces the same
structure. With a key, you must still tick consent before any content leaves the
host.

**Ask about this investigation** answers questions strictly from the evidence
pack. Ask it something the evidence cannot answer and it says so rather than
speculating.

If the email contains prompt-injection text written to manipulate AI tooling, a red banner
appears. The content was treated as data; no instruction in it was followed.

### MITRE ATT&CK

Mapped techniques with tactic, confidence, the findings that support them and an
explanation of why they apply. An email with no supporting evidence maps to
nothing. "Looks suspicious" is not grounds for a mapping.

## 5. Manage the case

**Email Investigation > Case management**

| Status | Use |
|---|---|
| New | Just created |
| Under Investigation | Being worked |
| Escalated | Handed to L2 |
| Resolved | Dealt with |
| Closed | Finished |

Record an **analyst verdict** (Phishing / Spam / Legitimate / Inconclusive) and a
reason. You can disagree with the tool: the verdict and your reasoning are stored
and appear in the report. Every change is written to the audit log.

Add notes as you work: what you checked, who you called, what you found. Notes
are timestamped, attributed and included in the report.

## 6. Act on the findings

The recommendations panel lists actions by priority with the rationale and who
needs to approve them.

**PhishGuard AI performs no containment.** It will never delete mail, block an
IP, change a firewall rule or disable an account. Every action goes through your
organisation's approved process.

Typical sequence for a confirmed phishing email:

1. Verify the sender through a known-good channel, never by replying.
2. Search the gateway for other recipients of the same campaign.
3. Check proxy, DNS and EDR telemetry for interaction.
4. Quarantine the message through the approved process.
5. If credentials were entered: reset them, revoke sessions, review MFA.
6. Submit confirmed indicators for blocking.
7. Escalate to L2 with the report attached.

## 7. Generate the report

**Incident Reports > Generate**, choose the case and the formats.

| Format | Use |
|---|---|
| PDF | The incident report for the ticket or for L2 |
| JSON | Complete structured payload for automation |
| CSV | IOCs, findings and ATT&CK mappings for a SIEM or spreadsheet |

Each generated file is hashed and listed in the report history.

## Interpreting the ML score

The ML probability appears alongside the findings. Treat it as a weak supporting
signal:

- It contributes at most 12 of the 100 risk points.
- It can never, on its own, produce a phishing verdict.
- It is a **demonstration model trained on synthetic data**. Its measured scores
  describe that synthetic corpus, not real mail.

If the rules and the model disagree, trust the findings. They come with
evidence you can read.

## Keyboard-free workflow (API)

```bash
# upload
EMAIL_ID=$(curl -s -F "file=@suspicious.eml" http://127.0.0.1:8000/emails/upload \
           | python3 -c "import sys,json;print(json.load(sys.stdin)['email']['email_id'])")

# analyse
curl -s -X POST http://127.0.0.1:8000/emails/$EMAIL_ID/analyze | python3 -m json.tool

# open a case
CASE=$(curl -s -X POST http://127.0.0.1:8000/investigations \
       -H 'Content-Type: application/json' \
       -d "{\"title\":\"Reported phishing\",\"priority\":\"High\",\"email_id\":\"$EMAIL_ID\"}" \
       | python3 -c "import sys,json;print(json.load(sys.stdin)['case_id'])")

# AI investigation (local engine)
curl -s -X POST http://127.0.0.1:8000/investigations/$CASE/ai-investigation \
     -H 'Content-Type: application/json' -d '{"consent_to_send_to_ai":false}'

# report
curl -s -X POST http://127.0.0.1:8000/reports/generate \
     -H 'Content-Type: application/json' \
     -d "{\"case_id\":\"$CASE\",\"formats\":[\"pdf\"]}"
```

## Good practice

- Work from the original `.eml`, not a forwarded copy, because forwarding rewrites the
  headers you need.
- Never re-fang a URL outside an isolated environment.
- Record *why* you reached your verdict. The next analyst reading the case needs
  your reasoning, not just the outcome.
- When confidence is low, say so in the case notes and list what you could not
  check.
- Absence of findings is not proof of safety. A well-targeted email written for one
  person may produce almost nothing for the tool to find.
