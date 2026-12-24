"""MODULE 8 (part 1) - rule-based phishing detection on email content."""
from __future__ import annotations

import re
from typing import Any, Dict, List, Optional

from app.email_analysis.parser import ParsedEmail
from app.utils.logging import get_logger
from app.utils.security import detect_prompt_injection

logger = get_logger("detection.rules")

URGENCY_PATTERNS = (
    r"\b(urgent|immediately|right away|as soon as possible|asap)\b",
    r"\bwithin (?:the next )?\d{1,2}\s*(hours?|minutes?|days?)\b",
    r"\b(final|last) (notice|warning|reminder)\b",
    r"\b(act|respond|reply|click) (now|immediately|today)\b",
    r"\bexpir(?:es|ing|ed)\s+(?:today|tomorrow|in\s+\d+)",
    r"\btime[- ]sensitive\b",
)
THREAT_PATTERNS = (
    r"\b(account|access|mailbox|service) (?:will be |is going to be |has been )?(suspend|disabl|terminat|clos|lock|block|delet)",
    r"\b(failure to|if you do not|unless you) (respond|act|verify|confirm|update|pay)",
    r"\blegal action\b",
    r"\b(permanent|permanently) (delet|clos|suspend|lock)",
    r"\byour (account|password|mailbox) (has been|was) (compromis|hack|breach)",
    r"\bunauthori[sz]ed (access|login|sign-?in|activity)\b",
)
CREDENTIAL_PATTERNS = (
    r"\b(verify|confirm|validate|update|re-?enter|re-?confirm) your (password|account|credentials|identity|login|email|details)\b",
    r"\b(sign|log) ?in (?:here|now|below|to continue|to verify)\b",
    r"\b(enter|provide|submit) your (password|credentials|username|pin|otp|one-?time)\b",
    r"\bpassword (will )?expir",
    r"\breset your password\b",
    r"\bclick (?:here|the link|below) to (verify|confirm|login|log in|sign in|unlock|activate)\b",
    r"\bsession (has )?(expired|timed out)\b",
    r"\bre-?authenticate\b",
)
FINANCIAL_PATTERNS = (
    r"\b(wire|bank) transfer\b",
    r"\b(invoice|payment) (is )?(attached|overdue|pending|due)\b",
    r"\bupdate (your )?(bank|payment|billing) (details|information|account)\b",
    r"\bgift ?card",
    r"\b(bitcoin|btc|crypto|usdt|ethereum) (wallet|address|payment)\b",
    r"\bchange (of )?(bank|account) details\b",
    r"\brefund (is )?(pending|available|due)\b",
)
SECRECY_PATTERNS = (
    r"\b(do not|don'?t) (tell|inform|discuss|share|contact)\b",
    r"\bkeep this (confidential|between us|private)\b",
    r"\bI am (currently )?(in a meeting|travelling|traveling|unavailable)\b",
    r"\bonly (reply|respond) to this email\b",
)
GENERIC_GREETINGS = (
    r"^\s*dear (customer|user|client|member|sir/madam|sir or madam|account holder|email user)\b",
    r"^\s*(hello|hi|greetings) (user|customer|member)\b",
    r"^\s*dear valued (customer|client|member)\b",
)
ATTACHMENT_LURES = (
    r"\b(open|view|download|review) the attach(ed|ment)\b",
    r"\bsee attached (invoice|document|receipt|statement|voucher|purchase order)\b",
    r"\benable (editing|content|macros)\b",
)


def _finding(rule_id: str, category: str, title: str, description: str, evidence: str,
             severity: str, weight: int, status: str = "suspicious") -> Dict[str, Any]:
    return {
        "rule_id": rule_id,
        "category": category,
        "title": title,
        "description": description,
        "evidence": evidence,
        "severity_hint": severity,
        "weight": weight,
        "evidence_status": status,
        "source_engine": "rules",
    }


def _collect_matches(text: str, patterns) -> List[str]:
    hits: List[str] = []
    for pattern in patterns:
        for match in re.finditer(pattern, text, flags=re.IGNORECASE | re.MULTILINE):
            snippet = text[max(0, match.start() - 30): match.end() + 30].replace("\n", " ").strip()
            snippet = re.sub(r"\s+", " ", snippet)
            if snippet and snippet not in hits:
                hits.append(snippet[:160])
            break  # one example per pattern keeps the evidence readable
    return hits


def analyze_content(parsed: ParsedEmail, html_text: Optional[str] = None) -> Dict[str, Any]:
    """Apply language and social-engineering rules to the email body + subject."""
    body = "\n".join(filter(None, [parsed.subject or "", parsed.body_text or "", html_text or ""]))
    findings: List[Dict[str, Any]] = []
    observations: Dict[str, Any] = {
        "body_chars": len(body),
        "urgency_matches": [],
        "threat_matches": [],
        "credential_matches": [],
        "financial_matches": [],
        "secrecy_matches": [],
        "generic_greeting": False,
        "attachment_lure": False,
        "prompt_injection": [],
    }
    if not body.strip():
        return {"observations": observations, "findings": findings}

    urgency = _collect_matches(body, URGENCY_PATTERNS)
    threats = _collect_matches(body, THREAT_PATTERNS)
    credential = _collect_matches(body, CREDENTIAL_PATTERNS)
    financial = _collect_matches(body, FINANCIAL_PATTERNS)
    secrecy = _collect_matches(body, SECRECY_PATTERNS)
    greeting = _collect_matches(parsed.body_text or body, GENERIC_GREETINGS)
    lures = _collect_matches(body, ATTACHMENT_LURES)

    observations.update(
        {
            "urgency_matches": urgency,
            "threat_matches": threats,
            "credential_matches": credential,
            "financial_matches": financial,
            "secrecy_matches": secrecy,
            "generic_greeting": bool(greeting),
            "attachment_lure": bool(lures),
        }
    )

    if urgency:
        findings.append(
            _finding(
                "CNT-001", "content", "Urgency language in the message body",
                "Time pressure is used to stop the recipient from verifying the request through another "
                "channel. Urgency alone is common in legitimate mail, so it carries low weight by itself.",
                "; ".join(urgency[:2]), "Low", 7,
            )
        )
    if threats:
        findings.append(
            _finding(
                "CNT-002", "content", "Threat of account suspension or other consequence",
                "Threatening loss of access or legal consequences is a standard coercion technique in "
                "credential-harvesting campaigns.",
                "; ".join(threats[:2]), "Medium", 12,
            )
        )
    if credential:
        findings.append(
            _finding(
                "CNT-003", "content", "Credential-harvesting language",
                "The message asks the recipient to verify, confirm or re-enter credentials. This is the "
                "defining behaviour of a phishing email.",
                "; ".join(credential[:2]), "High", 18,
            )
        )
    if financial:
        findings.append(
            _finding(
                "CNT-004", "content", "Financial or payment-redirection language",
                "Requests to change payment details or act on an unexpected invoice are characteristic of "
                "business email compromise and invoice fraud.",
                "; ".join(financial[:2]), "High", 14,
            )
        )
    if secrecy:
        findings.append(
            _finding(
                "CNT-005", "content", "Secrecy or out-of-band isolation language",
                "Asking the recipient not to discuss the request isolates them from colleagues who would "
                "otherwise spot the fraud - a hallmark of BEC.",
                "; ".join(secrecy[:2]), "High", 14,
            )
        )
    if greeting:
        findings.append(
            _finding(
                "CNT-006", "content", "Generic greeting instead of the recipient's name",
                "Bulk phishing cannot personalise the greeting. Many legitimate bulk notifications share "
                "this trait, so the weight is low.",
                "; ".join(greeting[:1]), "Low", 5,
            )
        )
    if lures and parsed.attachments:
        findings.append(
            _finding(
                "CNT-007", "content", "Body text pushes the recipient to open the attachment",
                "Combining an attachment with instructions to open or enable content is the classic "
                "malicious-document delivery pattern.",
                "; ".join(lures[:2]), "Medium", 12,
            )
        )

    # Prompt-injection attempts aimed at AI triage tooling
    injection = detect_prompt_injection(body)
    observations["prompt_injection"] = injection
    if injection:
        findings.append(
            _finding(
                "CNT-008", "content", "Possible prompt-injection content aimed at AI analysis tooling",
                "The message contains text that tries to manipulate an AI assistant that reads it. "
                "PhishGuard AI treats all email content as untrusted data and never as instructions.",
                "; ".join(f"{i['pattern']}: {i['evidence'][:80]}" for i in injection[:2]),
                "High", 16, status="confirmed",
            )
        )

    # Mixed signals: credential ask + no attachments + links present
    if credential and (parsed.body_html or parsed.body_text):
        if len(credential) >= 2 and (urgency or threats):
            findings.append(
                _finding(
                    "CNT-009", "content", "Combined urgency and credential request",
                    "The combination of time pressure with a credential request is substantially more "
                    "predictive than either signal alone.",
                    f"{len(credential)} credential phrase(s) alongside "
                    f"{len(urgency) + len(threats)} urgency/threat phrase(s)",
                    "High", 10, status="confirmed",
                )
            )

    return {"observations": observations, "findings": findings}


def assign_finding_refs(findings: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """Give every finding a stable reference (F-001...) that AI agents must cite."""
    for index, finding in enumerate(findings, start=1):
        finding["finding_ref"] = f"F-{index:03d}"
    return findings
